
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floatsitf(float16 *__return_storage_ptr__,int param_1)

{
  uint uVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_30 [8];
  
  if (param_1 == 0) {
    iVar3 = 0;
    uVar6 = 0;
    uVar5 = 0;
    uVar4 = 0;
  }
  else {
    local_30[3] = 0;
    local_30[2] = 0;
    local_30[1] = 0;
    local_30[0] = -param_1;
    if (-param_1 < 0) {
      local_30[0] = param_1;
    }
    uVar4 = 0x1f;
    if (local_30[0] != 0) {
      for (; local_30[0] >> uVar4 == 0; uVar4 = uVar4 - 1) {
      }
    }
    bVar2 = 0x70 - ((byte)uVar4 & 0x3f);
    iVar3 = (int)(char)-(bVar2 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_30 + iVar3 + 4);
    uVar1 = *(uint *)((int)local_30 + iVar3 + 8);
    uVar5 = uVar1 << (bVar2 & 0x1f) | uVar6 >> 0x20 - (bVar2 & 0x1f);
    uVar4 = (uVar4 & 0xff) * 0x10000 + 0x3fff0000 +
            ((*(int *)((int)local_30 + iVar3 + 0xc) << (bVar2 & 0x1f) |
             uVar1 >> 0x20 - (bVar2 & 0x1f)) ^ 0x10000) | param_1 & 0x80000000U;
    uVar6 = uVar6 << (bVar2 & 0x1f) | *(uint *)((int)local_30 + iVar3) >> 0x20 - (bVar2 & 0x1f);
    iVar3 = *(uint *)((int)local_30 + iVar3) << (bVar2 & 0x1f);
  }
  *(int *)__return_storage_ptr__ = iVar3;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar6;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar5;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = uVar4;
  return __return_storage_ptr__;
}

