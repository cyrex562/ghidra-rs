
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floatunsitf(float16 *__return_storage_ptr__,uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint local_30 [8];
  
  if (param_1 == 0) {
    iVar6 = 0;
    uVar5 = 0;
    uVar3 = 0;
    iVar7 = 0;
  }
  else {
    uVar5 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> uVar5 == 0; uVar5 = uVar5 - 1) {
      }
    }
    local_30[0] = param_1;
    local_30[3] = 0;
    local_30[2] = 0;
    local_30[1] = 0;
    bVar4 = 0x70 - ((byte)uVar5 & 0x3f);
    iVar6 = (int)(char)-(bVar4 >> 3 & 0xc);
    uVar1 = *(uint *)((int)local_30 + iVar6 + 8);
    uVar2 = *(uint *)((int)local_30 + iVar6 + 4);
    uVar3 = uVar1 << (bVar4 & 0x1f) | uVar2 >> 0x20 - (bVar4 & 0x1f);
    iVar7 = (uVar5 & 0xff) * 0x10000 + 0x3fff0000 +
            ((*(int *)((int)local_30 + iVar6 + 0xc) << (bVar4 & 0x1f) |
             uVar1 >> 0x20 - (bVar4 & 0x1f)) ^ 0x10000);
    uVar5 = uVar2 << (bVar4 & 0x1f) | *(uint *)((int)local_30 + iVar6) >> 0x20 - (bVar4 & 0x1f);
    iVar6 = *(uint *)((int)local_30 + iVar6) << (bVar4 & 0x1f);
  }
  *(int *)__return_storage_ptr__ = iVar6;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar5;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar3;
  *(int *)((int)__return_storage_ptr__ + 0xc) = iVar7;
  return __return_storage_ptr__;
}

