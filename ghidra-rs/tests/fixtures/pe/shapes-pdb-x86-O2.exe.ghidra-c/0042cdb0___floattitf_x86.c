
/* WARNING: Variable defined which should be unmapped: __return_storage_ptr__ */

float16 * __cdecl __floattitf_x86(float16 *__return_storage_ptr__,float16 param_1)

{
  int iVar1;
  char cVar2;
  byte bVar3;
  char cVar4;
  uint uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  char cVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  uint local_50 [16];
  
  if ((param_1._8_4_ == 0 && in_stack_0000001c == 0) &&
      (param_1._12_4_ == 0 && in_stack_00000020 == 0)) {
    uVar8 = 0;
    uVar15 = 0;
    uVar9 = 0;
    uVar5 = 0;
  }
  else {
    uVar8 = (int)in_stack_00000020 >> 0x1f;
    local_50[4] = (param_1._8_4_ ^ uVar8) - uVar8;
    uVar5 = (uint)((param_1._8_4_ ^ uVar8) < uVar8);
    uVar9 = (param_1._12_4_ ^ uVar8) - uVar8;
    local_50[5] = uVar9 - uVar5;
    uVar5 = (uint)((param_1._12_4_ ^ uVar8) < uVar8 || uVar9 < uVar5);
    uVar9 = (in_stack_0000001c ^ uVar8) - uVar8;
    local_50[6] = uVar9 - uVar5;
    local_50[7] = ((in_stack_00000020 ^ uVar8) - uVar8) -
                  (uint)((in_stack_0000001c ^ uVar8) < uVar8 || uVar9 < uVar5);
    uVar5 = in_stack_00000020 & 0x80000000;
    iVar13 = 0x1f;
    if (local_50[6] != 0) {
      for (; local_50[6] >> iVar13 == 0; iVar13 = iVar13 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_50[7] != 0) {
      for (; local_50[7] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar3 = (byte)iVar13 ^ 0x1f | 0x20;
    if (local_50[7] != 0) {
      bVar3 = (byte)iVar1 ^ 0x1f;
    }
    iVar13 = 0x1f;
    if (local_50[5] != 0) {
      for (; local_50[5] >> iVar13 == 0; iVar13 = iVar13 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_50[4] != 0) {
      for (; local_50[4] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar6 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_50[5] != 0) {
      bVar6 = (byte)iVar13 ^ 0x1f;
    }
    bVar6 = bVar6 + 0x40;
    if (local_50[6] != 0 || local_50[7] != 0) {
      bVar6 = bVar3;
    }
    bVar3 = bVar6 ^ 0x7f;
    if (bVar3 < 0x71) {
      bVar6 = 0x70 - bVar3;
      local_50[0] = local_50[4];
      local_50[1] = local_50[5];
      local_50[2] = local_50[6];
      local_50[3] = local_50[7];
      iVar13 = (int)(char)-(bVar6 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_50 + iVar13 + 8);
      uVar8 = *(uint *)((int)local_50 + iVar13 + 4);
      uVar9 = uVar10 << (bVar6 & 0x1f) | uVar8 >> 0x20 - (bVar6 & 0x1f);
      uVar15 = uVar8 << (bVar6 & 0x1f) | *(uint *)((int)local_50 + iVar13) >> 0x20 - (bVar6 & 0x1f);
      uVar8 = *(uint *)((int)local_50 + iVar13) << (bVar6 & 0x1f);
      uVar14 = (*(int *)((int)local_50 + iVar13 + 0xc) << (bVar6 & 0x1f) |
               uVar10 >> 0x20 - (bVar6 & 0x1f)) ^ 0x10000;
    }
    else {
      cVar12 = '\0';
      for (uVar9 = param_1._12_4_; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar12 = cVar12 + '\x01';
      }
      cVar4 = '\0';
      for (uVar9 = param_1._8_4_; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar4 = cVar4 + '\x01';
      }
      cVar12 = cVar12 + ' ';
      if (param_1._8_4_ != 0) {
        cVar12 = cVar4;
      }
      cVar4 = '\0';
      for (; (in_stack_00000020 & 1) == 0; in_stack_00000020 = in_stack_00000020 >> 1 | 0x80000000)
      {
        cVar4 = cVar4 + '\x01';
      }
      cVar2 = '\0';
      for (uVar9 = in_stack_0000001c; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      cVar4 = cVar4 + ' ';
      if (in_stack_0000001c != 0) {
        cVar4 = cVar2;
      }
      cVar4 = cVar4 + '@';
      if (param_1._8_4_ != 0 || param_1._12_4_ != 0) {
        cVar4 = cVar12;
      }
      uVar7 = CONCAT11('\x0e' - bVar6,'\x0e' - bVar6) & 0x7fff;
      local_50[8] = 0;
      local_50[9] = 0;
      local_50[10] = 0;
      local_50[0xb] = 0;
      bVar6 = (byte)uVar7;
      uVar10 = (uint)(bVar6 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_50 + uVar10 + 0x18);
      uVar8 = *(uint *)((int)local_50 + uVar10 + 0x1c);
      uVar16 = uVar9 >> (bVar6 & 0x1f) | uVar8 << 0x20 - (bVar6 & 0x1f);
      uVar15 = *(uint *)((int)local_50 + uVar10 + 0x14);
      uVar14 = uVar15 >> (bVar6 & 0x1f) | uVar9 << 0x20 - (bVar6 & 0x1f);
      uVar10 = *(uint *)((int)local_50 + uVar10 + 0x10) >> (bVar6 & 0x1f) |
               uVar15 << 0x20 - (bVar6 & 0x1f);
      uVar9 = (uint)(0xfffffffe < uVar10);
      uVar11 = uVar14 + uVar9;
      uVar9 = (uint)CARRY4(uVar14,uVar9);
      uVar15 = uVar16 + uVar9;
      uVar9 = (uVar8 >> (bVar6 & 0x1f) ^ 0x20000) + (uint)CARRY4(uVar16,uVar9);
      uVar14 = uVar9 >> 1;
      uVar9 = uVar9 * -0x80000000 | uVar15 >> 1;
      uVar15 = uVar15 * -0x80000000 | uVar11 >> 1;
      uVar8 = ~(uint)(cVar4 == (char)(uVar7 >> 8)) & (uVar11 * -0x80000000 | uVar10 + 1 >> 1);
    }
    uVar5 = (uint)bVar3 * 0x10000 + 0x3fff0000 + uVar14 | uVar5;
  }
  *(uint *)__return_storage_ptr__ = uVar8;
  *(uint *)((int)__return_storage_ptr__ + 4) = uVar15;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar9;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = uVar5;
  return __return_storage_ptr__;
}

