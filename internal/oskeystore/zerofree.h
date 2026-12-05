#ifndef KEYLATCH_ZEROFREE_H
#define KEYLATCH_ZEROFREE_H

#include <stdlib.h>

// Overwrites a buffer that held a secret before releasing it.
static inline void klFree(void *data, int length) {
	if (data == NULL) return;
	volatile unsigned char *bytes = (volatile unsigned char *)data;
	for (int i = 0; i < length; i++) bytes[i] = 0;
	free(data);
}

#endif
