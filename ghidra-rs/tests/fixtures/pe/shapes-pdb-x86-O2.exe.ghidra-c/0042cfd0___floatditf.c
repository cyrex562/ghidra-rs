
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floatditf(float16 *__return_storage_ptr__,long64 param_1)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint in_stack_00000008;
  uint local_30 [8];
  
  if (in_stack_00000008 == 0 && (uint)param_1 == 0) {
    iVar7 = 0;
    uVar6 = 0;
    uVar2 = 0;
    uVar5 = 0;
  }
  else {
    uVar2 = (int)(uint)param_1 >> 0x1f;
    local_30[0] = (in_stack_00000008 ^ uVar2) - uVar2;
    local_30[1] = (((uint)param_1 ^ uVar2) - uVar2) - (uint)((in_stack_00000008 ^ uVar2) < uVar2);
    iVar7 = 0x1f;
    if (local_30[0] != 0) {
      for (; local_30[0] >> iVar7 == 0; iVar7 = iVar7 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_30[1] != 0) {
      for (; local_30[1] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    local_30[3] = 0;
    local_30[2] = 0;
    bVar4 = (byte)iVar7 ^ 0x1f | 0x20;
    if (local_30[1] != 0) {
      bVar4 = (byte)iVar1 ^ 0x1f;
    }
    bVar3 = 0x70 - (bVar4 ^ 0x3f);
    iVar7 = (int)(char)-(bVar3 >> 3 & 0xc);
    uVar5 = *(uint *)((int)local_30 + iVar7 + 8);
    uVar6 = *(uint *)((int)local_30 + iVar7 + 4);
    uVar2 = uVar5 << (bVar3 & 0x1f) | uVar6 >> 0x20 - (bVar3 & 0x1f);
    uVar5 = ((bVar4 ^ 0x3f) & 0x7f) * 0x10000 + 0x3fff0000 +
            ((*(int *)((int)local_30 + iVar7 + 0xc) << (bVar3 & 0x1f) |
             uVar5 >> 0x20 - (bVar3 & 0x1f)) ^ 0x10000) | (uint)param_1 & 0x80000000;
    uVar6 = uVar6 << (bVar3 & 0x1f) | *(uint *)((int)local_30 + iVar7) >> 0x20 - (bVar3 & 0x1f);
    iVar7 = *(uint *)((int)local_30 + iVar7) << (bVar3 & 0x1f);
  }
  *(int *)__return_storage_ptr__ = iVar7;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar6;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar2;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = uVar5;
  return __return_storage_ptr__;
}

