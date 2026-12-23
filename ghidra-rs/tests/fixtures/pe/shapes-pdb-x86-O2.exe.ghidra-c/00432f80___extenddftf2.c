
float16 * __cdecl __extenddftf2(float16 *__return_storage_ptr__,double param_1)

{
  uint uVar1;
  undefined1 auVar2 [16];
  byte bVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint in_stack_00000008;
  uint local_30 [8];
  
  auVar2._4_4_ = param_1._0_4_;
  auVar2._0_4_ = in_stack_00000008;
  local_30[1] = param_1._0_4_ & 0x7fffffff;
  uVar4 = local_30[1] - 0x100000 >> 0x15;
  if (uVar4 < 0x3ff) {
    iVar7 = 0;
    uVar9 = param_1._0_4_ << 0x1c | in_stack_00000008 >> 4;
    uVar6 = in_stack_00000008 << 0x1c;
    uVar8 = (local_30[1] >> 4) + 0x3c000000;
  }
  else {
    uVar4 = local_30[1] >> 0x14;
    if (uVar4 < 0x7ff) {
      if (in_stack_00000008 == 0 && ((ulonglong)param_1 & 0x7fffffff) == 0) {
        iVar7 = 0;
        uVar6 = 0;
        uVar9 = 0;
        uVar8 = 0;
        uVar4 = 0;
      }
      else {
        uVar4 = 0x1f;
        if (in_stack_00000008 != 0) {
          for (; in_stack_00000008 >> uVar4 == 0; uVar4 = uVar4 - 1) {
          }
        }
        uVar6 = 0x1f;
        if (((ulonglong)param_1 & 0x7fffffff) != 0) {
          for (; local_30[1] >> uVar6 == 0; uVar6 = uVar6 - 1) {
          }
        }
        local_30[3] = 0;
        local_30[2] = 0;
        uVar8 = uVar4 ^ 0x1f | 0x20;
        if (((ulonglong)param_1 & 0x7fffffff) != 0) {
          uVar8 = uVar6 ^ 0x1f;
        }
        bVar3 = (char)uVar8 + 0x31;
        uVar4 = CONCAT31((int3)(uVar8 >> 8),bVar3);
        iVar7 = (int)(char)-(bVar3 >> 3 & 0xc);
        uVar6 = *(uint *)((int)local_30 + iVar7 + 8);
        uVar1 = *(uint *)((int)local_30 + iVar7 + 4);
        uVar9 = uVar6 << (bVar3 & 0x1f) | uVar1 >> 0x20 - (bVar3 & 0x1f);
        uVar8 = (0x3c01 - (uVar8 + 0x75 & 0x7f)) * 0x10000 |
                (*(int *)((int)local_30 + iVar7 + 0xc) << (bVar3 & 0x1f) |
                uVar6 >> 0x20 - (bVar3 & 0x1f)) ^ 0x10000;
        uVar6 = uVar1 << (bVar3 & 0x1f) | *(uint *)((int)local_30 + iVar7) >> 0x20 - (bVar3 & 0x1f);
        iVar7 = *(uint *)((int)local_30 + iVar7) << (bVar3 & 0x1f);
      }
    }
    else {
      iVar7 = 0;
      uVar9 = param_1._0_4_ << 0x1c | in_stack_00000008 >> 4;
      uVar6 = in_stack_00000008 << 0x1c;
      uVar8 = local_30[1] >> 4 | 0x7fff0000;
    }
  }
  auVar2._8_8_ = 0;
  iVar5 = movmskpd(uVar4,auVar2);
  *(int *)__return_storage_ptr__ = iVar7;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar6;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar9;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = iVar5 << 0x1f | uVar8;
  return __return_storage_ptr__;
}

