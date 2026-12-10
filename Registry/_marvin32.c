/*
 * Optional fast incremental Marvin32 implementation for the streaming
 * Registry transaction-log recovery path.
 *
 * The algorithm is a line-for-line port of the Marvin32 variant used by
 * Registry.RegistryParse.HvLEBlock.marvin32_hash (fixed seed
 * 0x82EF4D887A4E55C5, little-endian dword mixing and the same tail
 * finalization).  The Python implementation remains the authoritative
 * fallback when this extension cannot be built or loaded.
 *
 * This file is part of python-registry and is licensed under the Apache
 * License, Version 2.0.
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    PyObject_HEAD
    uint32_t lo;
    uint32_t hi;
    unsigned char pending[4];
    int pending_len;
} Marvin32Object;

static inline uint32_t marvin_rotl(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32 - n));
}

static inline void marvin_mix(uint32_t *lo, uint32_t *hi, uint32_t val) {
    *lo += val;
    *hi ^= *lo;
    *lo = marvin_rotl(*lo, 20) + *hi;
    *hi = marvin_rotl(*hi, 9) ^ *lo;
    *lo = marvin_rotl(*lo, 27) + *hi;
    *hi = marvin_rotl(*hi, 19);
}

static PyObject *
marvin32_new(PyTypeObject *type, PyObject *args, PyObject *kwds)
{
    Marvin32Object *self = (Marvin32Object *)type->tp_alloc(type, 0);
    if (self == NULL) {
        return NULL;
    }
    /* c_uint32(seed) takes the low dword; seed >> 32 is the high dword. */
    self->lo = 0x7A4E55C5u;
    self->hi = 0x82EF4D88u;
    self->pending_len = 0;
    return (PyObject *)self;
}

static int
marvin32_init(Marvin32Object *self, PyObject *args, PyObject *kwds)
{
    self->lo = 0x7A4E55C5u;
    self->hi = 0x82EF4D88u;
    self->pending_len = 0;
    return 0;
}

static PyObject *
marvin32_update(Marvin32Object *self, PyObject *args)
{
    Py_buffer view;
    if (PyArg_ParseTuple(args, "y*", &view) < 0) {
        return NULL;
    }

    const unsigned char *data = (const unsigned char *)view.buf;
    Py_ssize_t len = view.len;
    Py_ssize_t i = 0;

    /* Combine the sub-dword tail carried from the previous chunk with the
     * beginning of this chunk so that dwords are consumed from the start of
     * the hashed byte stream exactly as the one-shot implementation does. */
    if (self->pending_len > 0) {
        unsigned char assembled[4];
        int have = self->pending_len;
        memcpy(assembled, self->pending, (size_t)have);
        while (have < 4 && i < len) {
            assembled[have++] = data[i++];
        }
        if (have == 4) {
            uint32_t val = (uint32_t)assembled[0]
                         | ((uint32_t)assembled[1] << 8)
                         | ((uint32_t)assembled[2] << 16)
                         | ((uint32_t)assembled[3] << 24);
            marvin_mix(&self->lo, &self->hi, val);
            self->pending_len = 0;
        } else {
            memcpy(self->pending, assembled, (size_t)have);
            self->pending_len = have;
            PyBuffer_Release(&view);
            Py_RETURN_NONE;
        }
    }

    while (i + 4 <= len) {
        uint32_t val = (uint32_t)data[i]
                     | ((uint32_t)data[i + 1] << 8)
                     | ((uint32_t)data[i + 2] << 16)
                     | ((uint32_t)data[i + 3] << 24);
        marvin_mix(&self->lo, &self->hi, val);
        i += 4;
    }

    self->pending_len = (int)(len - i);
    if (self->pending_len > 0) {
        memcpy(self->pending, data + i, (size_t)self->pending_len);
    }

    PyBuffer_Release(&view);
    Py_RETURN_NONE;
}

static PyObject *
marvin32_digest(Marvin32Object *self, PyObject *Py_UNUSED(args))
{
    uint32_t final_val = 0x80u;
    int n = self->pending_len;

    if (n == 3) {
        final_val = (final_val << 8) | self->pending[2];
    } else if (n == 2) {
        final_val = (final_val << 8) | self->pending[1];
    } else if (n == 1) {
        final_val = (final_val << 8) | self->pending[0];
    }

    marvin_mix(&self->lo, &self->hi, final_val);
    marvin_mix(&self->lo, &self->hi, 0);

    uint64_t result = ((uint64_t)self->hi << 32) | (uint64_t)self->lo;
    return PyLong_FromUnsignedLongLong(result);
}

static PyMethodDef marvin32_methods[] = {
    {"update", (PyCFunction)marvin32_update, METH_VARARGS,
     "Feed another chunk of bytes into the hash."},
    {"digest", (PyCFunction)marvin32_digest, METH_NOARGS,
     "Return the 64-bit Marvin32 hash of all fed bytes."},
    {NULL, NULL, 0, NULL}
};

static PyTypeObject Marvin32Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "Registry._marvin32.Marvin32",
    .tp_basicsize = sizeof(Marvin32Object),
    .tp_itemsize = 0,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Incremental Marvin32 hasher matching RegistryParse.HvLEBlock.",
    .tp_new = marvin32_new,
    .tp_init = (initproc)marvin32_init,
    .tp_methods = marvin32_methods,
};

static PyObject *
marvin32_hash(PyObject *self, PyObject *args)
{
    /* Reuse the stateful type so the one-shot and incremental paths share
     * exactly the same mixing and tail finalization code. */
    Marvin32Object *hasher = (Marvin32Object *)marvin32_new(&Marvin32Type, NULL, NULL);
    if (hasher == NULL) {
        return NULL;
    }

    PyObject *update_result = marvin32_update(hasher, args);
    if (update_result == NULL) {
        Py_DECREF(hasher);
        return NULL;
    }
    Py_DECREF(update_result);

    PyObject *result = marvin32_digest(hasher, NULL);
    Py_DECREF(hasher);
    return result;
}

static PyMethodDef marvin32_module_methods[] = {
    {"marvin32_hash", (PyCFunction)marvin32_hash, METH_VARARGS,
     "One-shot Marvin32 hash with the fixed transaction-log seed."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef marvin32_module = {
    PyModuleDef_HEAD_INIT,
    "_marvin32",
    "Optional fast Marvin32 hasher for streaming log recovery.",
    -1,
    marvin32_module_methods,
    NULL, NULL, NULL, NULL
};

PyMODINIT_FUNC
PyInit__marvin32(void)
{
    if (PyType_Ready(&Marvin32Type) < 0) {
        return NULL;
    }
    PyObject *module = PyModule_Create(&marvin32_module);
    if (module == NULL) {
        return NULL;
    }
    Py_INCREF(&Marvin32Type);
    if (PyModule_AddObject(module, "Marvin32", (PyObject *)&Marvin32Type) < 0) {
        Py_DECREF(&Marvin32Type);
        Py_DECREF(module);
        return NULL;
    }
    return module;
}
