
float10 * __cdecl __floatuntixf(float10 *__return_storage_ptr__,ulong128 param_1)

{
  int iVar1;
  float10 *pfVar2;
  int iVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint in_stack_00000008;
  float10 *local_60;
  uint local_5c [11];
  float10 *local_30;
  uint local_2c [7];
  
  pfVar2 = (float10 *)(in_stack_00000008 | param_1._4_4_);
  if ((__return_storage_ptr__ != (float10 *)0x0 || (uint)param_1 != 0) || pfVar2 != (float10 *)0x0)
  {
    iVar3 = 0x1f;
    if ((uint)param_1 != 0) {
      for (; (uint)param_1 >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_1._4_4_ != 0) {
      for (; param_1._4_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar4 = (byte)iVar3 ^ 0x1f | 0x20;
    if (param_1._4_4_ != 0) {
      bVar4 = (byte)iVar1 ^ 0x1f;
    }
    iVar3 = 0x1f;
    if (__return_storage_ptr__ != (float10 *)0x0) {
      for (; (uint)__return_storage_ptr__ >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (in_stack_00000008 != 0) {
      for (; in_stack_00000008 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar5 = (byte)iVar3 ^ 0x1f | 0x20;
    if (in_stack_00000008 != 0) {
      bVar5 = (byte)iVar1 ^ 0x1f;
    }
    bVar5 = bVar5 + 0x40;
    if ((uint)param_1 != 0 || param_1._4_4_ != 0) {
      bVar5 = bVar4;
    }
    if ((bVar5 ^ 0x7f) < 0x40) {
      local_2c[1] = (uint)param_1;
      local_5c[7] = 0;
      local_5c[8] = 0;
      local_5c[9] = 0;
      local_5c[10] = 0;
      local_30 = __return_storage_ptr__;
      iVar3 = (int)(char)-((bVar5 ^ 0x40) >> 3 & 0xc);
      bVar4 = (bVar5 ^ 0x40) & 0x1f;
      uVar6 = (*(int *)((int)local_2c + iVar3 + 4) << bVar4 |
              *(uint *)((int)local_2c + iVar3) >> 0x20 - bVar4) & 0xffff;
    }
    else {
      local_5c[3] = 0;
      local_5c[4] = 0;
      local_5c[5] = 0;
      local_5c[6] = 0;
      for (; (in_stack_00000008 & 1) == 0; in_stack_00000008 = in_stack_00000008 >> 1 | 0x80000000)
      {
      }
      for (pfVar2 = __return_storage_ptr__; ((uint)pfVar2 & 1) == 0;
          pfVar2 = (float10 *)((uint)pfVar2 >> 1 | 0x80000000)) {
      }
      for (uVar6 = param_1._4_4_; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
      }
      for (uVar6 = (uint)param_1; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
      }
      local_60 = __return_storage_ptr__;
      bVar4 = bVar5 ^ 0x3f;
      local_5c[1] = (uint)param_1;
      local_5c[2] = param_1._4_4_;
      uVar7 = (uint)(bVar4 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_5c + uVar7 + 4);
      uVar6 = ((uVar6 >> (bVar4 & 0x1f) |
               *(int *)((int)local_5c + uVar7 + 8) << 0x20 - (bVar4 & 0x1f)) +
               (uint)CARRY4(*(uint *)((int)local_5c + uVar7) >> (bVar4 & 0x1f) |
                            uVar6 << 0x20 - (bVar4 & 0x1f),
                            (uint)(0xfffffffe <
                                  (*(uint *)((int)local_5c + (uVar7 - 4)) >> (bVar4 & 0x1f) |
                                  *(uint *)((int)local_5c + uVar7) << 0x20 - (bVar4 & 0x1f)))) &
              0xffff) >> 1;
    }
    pfVar2 = (float10 *)((bVar5 ^ 0x7f) + 0x3fff + uVar6);
  }
  return pfVar2;
}

