#ifndef CAG_CONTAINER_H
#define CAG_CONTAINER_H

/*
 * cagent/container.h -- the stub's view of the container contract.
 *
 * The original 342-line container.h was divided into a reader header
 * (container_read.h: the on-disk layout and every symbol the stub calls) and a
 * builder header that belongs to the packer. This file is the split
 * version kept under the original name so stub sources can keep including
 * "cagent/container.h"; it deliberately declares no builder symbol. New code
 * should include container_read.h directly.
 */

#include "container_read.h"

#endif /* CAG_CONTAINER_H */
