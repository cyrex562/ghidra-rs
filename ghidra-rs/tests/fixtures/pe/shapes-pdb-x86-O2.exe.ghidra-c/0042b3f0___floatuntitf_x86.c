
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floatuntitf_x86(float16 *__return_storage_ptr__,float16 param_1)

{
  int iVar1;
  char cVar2;
  byte bVar3;
  char cVar4;
  uint uVar5;
  byte bVar6;
  byte bVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  uint local_68;
  uint local_50 [16];
  
  if ((param_1._8_4_ == 0 && in_stack_0000001c == 0) &&
      (param_1._12_4_ == 0 && in_stack_00000020 == 0)) {
    uVar10 = 0;
    uVar12 = 0;
    local_68 = 0;
    iVar8 = 0;
  }
  else {
    iVar8 = 0x1f;
    if (in_stack_0000001c != 0) {
      for (; in_stack_0000001c >> iVar8 == 0; iVar8 = iVar8 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (in_stack_00000020 != 0) {
      for (; in_stack_00000020 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar6 = (byte)iVar8 ^ 0x1f | 0x20;
    if (in_stack_00000020 != 0) {
      bVar6 = (byte)iVar1 ^ 0x1f;
    }
    iVar8 = 0x1f;
    if (param_1._8_4_ != 0) {
      for (; param_1._8_4_ >> iVar8 == 0; iVar8 = iVar8 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_1._12_4_ != 0) {
      for (; param_1._12_4_ >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar3 = (byte)iVar8 ^ 0x1f | 0x20;
    if (param_1._12_4_ != 0) {
      bVar3 = (byte)iVar1 ^ 0x1f;
    }
    bVar3 = bVar3 + 0x40;
    if (in_stack_0000001c != 0 || in_stack_00000020 != 0) {
      bVar3 = bVar6;
    }
    if ((bVar3 ^ 0x7f) < 0x71) {
      bVar6 = 0x70 - (bVar3 ^ 0x7f);
      local_50[0] = param_1._8_4_;
      local_50[1] = param_1._12_4_;
      iVar8 = (int)(char)-(bVar6 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_50 + iVar8 + 4);
      uVar5 = *(uint *)((int)local_50 + iVar8 + 8);
      local_68 = uVar5 << (bVar6 & 0x1f) | uVar10 >> 0x20 - (bVar6 & 0x1f);
      uVar12 = uVar10 << (bVar6 & 0x1f) | *(uint *)((int)local_50 + iVar8) >> 0x20 - (bVar6 & 0x1f);
      uVar10 = *(uint *)((int)local_50 + iVar8) << (bVar6 & 0x1f);
      uVar11 = (*(int *)((int)local_50 + iVar8 + 0xc) << (bVar6 & 0x1f) |
               uVar5 >> 0x20 - (bVar6 & 0x1f)) ^ 0x10000;
    }
    else {
      cVar4 = '\0';
      for (uVar10 = param_1._12_4_; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar4 = cVar4 + '\x01';
      }
      bVar6 = 0;
      for (uVar10 = param_1._8_4_; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        bVar6 = bVar6 + 1;
      }
      bVar7 = cVar4 + 0x20;
      if (param_1._8_4_ != 0) {
        bVar7 = bVar6;
      }
      cVar4 = '\0';
      for (; (in_stack_00000020 & 1) == 0; in_stack_00000020 = in_stack_00000020 >> 1 | 0x80000000)
      {
        cVar4 = cVar4 + '\x01';
      }
      cVar2 = '\0';
      for (uVar10 = in_stack_0000001c; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      cVar4 = cVar4 + ' ';
      if (in_stack_0000001c != 0) {
        cVar4 = cVar2;
      }
      local_50[4] = param_1._8_4_;
      bVar6 = cVar4 + 0x40;
      if (param_1._8_4_ != 0 || param_1._12_4_ != 0) {
        bVar6 = bVar7;
      }
      bVar7 = 0xe - bVar3;
      local_50[8] = 0;
      local_50[9] = 0;
      local_50[10] = 0;
      local_50[0xb] = 0;
      local_50[5] = param_1._12_4_;
      uVar9 = (uint)(bVar7 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_50 + uVar9 + 0x18);
      uVar12 = *(uint *)((int)local_50 + uVar9 + 0x1c);
      uVar13 = uVar10 >> (bVar7 & 0x1f) | uVar12 << 0x20 - (bVar7 & 0x1f);
      uVar5 = *(uint *)((int)local_50 + uVar9 + 0x14);
      uVar11 = uVar5 >> (bVar7 & 0x1f) | uVar10 << 0x20 - (bVar7 & 0x1f);
      uVar5 = *(uint *)((int)local_50 + uVar9 + 0x10) >> (bVar7 & 0x1f) |
              uVar5 << 0x20 - (bVar7 & 0x1f);
      uVar10 = (uint)(0xfffffffe < uVar5);
      uVar9 = uVar11 + uVar10;
      uVar10 = (uint)CARRY4(uVar11,uVar10);
      uVar14 = uVar13 + uVar10;
      uVar10 = (uVar12 >> (bVar7 & 0x1f) ^ 0x20000) + (uint)CARRY4(uVar13,uVar10);
      uVar11 = uVar10 >> 1;
      local_68 = uVar10 * -0x80000000 | uVar14 >> 1;
      uVar12 = uVar14 * -0x80000000 | uVar9 >> 1;
      uVar10 = ~(uint)(bVar6 == (bVar7 & 0x7f)) & (uVar9 * -0x80000000 | uVar5 + 1 >> 1);
    }
    iVar8 = (uint)((ushort)((ushort)bVar3 << 8 ^ 0x7f00) >> 8) * 0x10000 + 0x3fff0000 + uVar11;
  }
  *(uint *)__return_storage_ptr__ = uVar10;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar12;
  *(uint *)((int)__return_storage_ptr__ + 8) = local_68;
  *(int *)((int)__return_storage_ptr__ + 0xc) = iVar8;
  return __return_storage_ptr__;
}

