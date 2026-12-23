
float10 * __cdecl __floattixf(float10 *__return_storage_ptr__,ulong128 param_1)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  char cVar4;
  float10 *pfVar5;
  uint uVar6;
  uint uVar7;
  byte bVar8;
  byte bVar9;
  uint uVar10;
  uint in_stack_00000008;
  uint local_60 [13];
  uint local_2c [7];
  
  pfVar5 = (float10 *)(in_stack_00000008 | param_1._4_4_);
  if ((__return_storage_ptr__ != (float10 *)0x0 || (uint)param_1 != 0) || pfVar5 != (float10 *)0x0)
  {
    uVar6 = (int)param_1._4_4_ >> 0x1f;
    local_60[0] = ((uint)__return_storage_ptr__ ^ uVar6) - uVar6;
    uVar10 = (uint)(((uint)__return_storage_ptr__ ^ uVar6) < uVar6);
    uVar1 = (in_stack_00000008 ^ uVar6) - uVar6;
    local_60[1] = uVar1 - uVar10;
    uVar10 = (uint)((in_stack_00000008 ^ uVar6) < uVar6 || uVar1 < uVar10);
    uVar1 = ((uint)param_1 ^ uVar6) - uVar6;
    local_60[2] = uVar1 - uVar10;
    local_60[3] = ((param_1._4_4_ ^ uVar6) - uVar6) -
                  (uint)(((uint)param_1 ^ uVar6) < uVar6 || uVar1 < uVar10);
    iVar2 = 0x1f;
    if (local_60[2] != 0) {
      for (; local_60[2] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    iVar3 = 0x1f;
    if (local_60[3] != 0) {
      for (; local_60[3] >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar8 = (byte)iVar2 ^ 0x1f | 0x20;
    if (local_60[3] != 0) {
      bVar8 = (byte)iVar3 ^ 0x1f;
    }
    iVar2 = 0x1f;
    if (local_60[0] != 0) {
      for (; local_60[0] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    iVar3 = 0x1f;
    if (local_60[1] != 0) {
      for (; local_60[1] >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    bVar9 = (byte)iVar2 ^ 0x1f | 0x20;
    if (local_60[1] != 0) {
      bVar9 = (byte)iVar3 ^ 0x1f;
    }
    bVar9 = bVar9 + 0x40;
    if (local_60[2] != 0 || local_60[3] != 0) {
      bVar9 = bVar8;
    }
    if ((bVar9 ^ 0x7f) < 0x40) {
      local_2c[0] = local_60[1];
      local_2c[1] = local_60[2];
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      uVar10 = (ushort)(CONCAT11(bVar9,(bVar9 ^ 0x40) >> 3) ^ 0x7f00) & 0xffffff0c;
      local_60[0xc] = local_60[0];
      cVar4 = -(char)uVar10;
      uVar7 = CONCAT31((int3)(uVar10 >> 8),cVar4);
      bVar8 = (bVar9 ^ 0x40) & 0x1f;
      uVar10 = (*(int *)((int)local_2c + cVar4 + 4) << bVar8 |
               *(uint *)((int)local_2c + (int)cVar4) >> 0x20 - bVar8) & 0xffff;
    }
    else {
      for (; (in_stack_00000008 & 1) == 0; in_stack_00000008 = in_stack_00000008 >> 1 | 0x80000000)
      {
      }
      for (; ((uint)__return_storage_ptr__ & 1) == 0;
          __return_storage_ptr__ = (float10 *)((uint)__return_storage_ptr__ >> 1 | 0x80000000)) {
      }
      for (; ((uint)param_1 & 1) == 0; param_1._0_4_ = (uint)param_1 >> 1 | 0x80000000) {
      }
      for (uVar10 = param_1._4_4_; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
      }
      bVar8 = bVar9 ^ 0x3f;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar6 = (uint)(bVar8 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_60 + uVar6 + 8);
      uVar1 = *(uint *)((int)local_60 + uVar6 + 4);
      uVar7 = (uint)(bVar9 ^ 0x7f) << 8;
      uVar10 = ((uVar10 >> (bVar8 & 0x1f) |
                *(int *)((int)local_60 + uVar6 + 0xc) << 0x20 - (bVar8 & 0x1f)) +
                (uint)CARRY4(uVar1 >> (bVar8 & 0x1f) | uVar10 << 0x20 - (bVar8 & 0x1f),
                             (uint)(0xfffffffe <
                                   (*(uint *)((int)local_60 + uVar6) >> (bVar8 & 0x1f) |
                                   uVar1 << 0x20 - (bVar8 & 0x1f)))) & 0xffff) >> 1;
    }
    pfVar5 = (float10 *)(param_1._4_4_ >> 0x10 & 0x8000 | (uVar7 >> 8) + 0x3fff + uVar10);
  }
  return pfVar5;
}

