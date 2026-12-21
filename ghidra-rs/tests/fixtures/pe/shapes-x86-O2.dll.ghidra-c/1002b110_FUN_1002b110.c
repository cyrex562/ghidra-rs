
void __cdecl FUN_1002b110(uint *param_1)

{
  int iVar1;
  char cVar2;
  byte bVar3;
  char cVar4;
  byte bVar5;
  byte bVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint in_stack_00000014;
  uint in_stack_00000018;
  uint in_stack_0000001c;
  uint in_stack_00000020;
  uint local_68;
  uint local_50 [16];
  
  if ((in_stack_00000014 == 0 && in_stack_0000001c == 0) &&
      (in_stack_00000018 == 0 && in_stack_00000020 == 0)) {
    uVar11 = 0;
    uVar13 = 0;
    local_68 = 0;
    uVar12 = 0;
  }
  else {
    iVar7 = 0x1f;
    if (in_stack_0000001c != 0) {
      for (; in_stack_0000001c >> iVar7 == 0; iVar7 = iVar7 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (in_stack_00000020 != 0) {
      for (; in_stack_00000020 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar5 = (byte)iVar7 ^ 0x1f | 0x20;
    if (in_stack_00000020 != 0) {
      bVar5 = (byte)iVar1 ^ 0x1f;
    }
    iVar7 = 0x1f;
    if (in_stack_00000014 != 0) {
      for (; in_stack_00000014 >> iVar7 == 0; iVar7 = iVar7 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (in_stack_00000018 != 0) {
      for (; in_stack_00000018 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar3 = (byte)iVar7 ^ 0x1f | 0x20;
    if (in_stack_00000018 != 0) {
      bVar3 = (byte)iVar1 ^ 0x1f;
    }
    bVar3 = bVar3 + 0x40;
    if (in_stack_0000001c != 0 || in_stack_00000020 != 0) {
      bVar3 = bVar5;
    }
    if ((bVar3 ^ 0x7f) < 0x71) {
      bVar5 = 0x70 - (bVar3 ^ 0x7f);
      iVar7 = (int)(char)-(bVar5 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_50 + iVar7 + 4);
      uVar8 = *(uint *)((int)local_50 + iVar7 + 8);
      local_68 = uVar8 << (bVar5 & 0x1f) | uVar12 >> 0x20 - (bVar5 & 0x1f);
      uVar13 = uVar12 << (bVar5 & 0x1f) | *(uint *)((int)local_50 + iVar7) >> 0x20 - (bVar5 & 0x1f);
      uVar11 = *(uint *)((int)local_50 + iVar7) << (bVar5 & 0x1f);
      uVar12 = (*(int *)((int)local_50 + iVar7 + 0xc) << (bVar5 & 0x1f) |
               uVar8 >> 0x20 - (bVar5 & 0x1f)) ^ 0x10000;
    }
    else {
      cVar4 = '\0';
      for (uVar12 = in_stack_00000018; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        cVar4 = cVar4 + '\x01';
      }
      bVar5 = 0;
      for (uVar12 = in_stack_00000014; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        bVar5 = bVar5 + 1;
      }
      bVar6 = cVar4 + 0x20;
      if (in_stack_00000014 != 0) {
        bVar6 = bVar5;
      }
      cVar4 = '\0';
      for (; (in_stack_00000020 & 1) == 0; in_stack_00000020 = in_stack_00000020 >> 1 | 0x80000000)
      {
        cVar4 = cVar4 + '\x01';
      }
      cVar2 = '\0';
      for (uVar12 = in_stack_0000001c; (uVar12 & 1) == 0; uVar12 = uVar12 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      cVar4 = cVar4 + ' ';
      if (in_stack_0000001c != 0) {
        cVar4 = cVar2;
      }
      bVar5 = cVar4 + 0x40;
      if (in_stack_00000014 != 0 || in_stack_00000018 != 0) {
        bVar5 = bVar6;
      }
      bVar6 = 0xe - bVar3;
      local_50[8] = 0;
      local_50[9] = 0;
      local_50[10] = 0;
      local_50[0xb] = 0;
      uVar8 = (uint)(bVar6 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_50 + uVar8 + 0x18);
      uVar11 = *(uint *)((int)local_50 + uVar8 + 0x1c);
      uVar14 = uVar12 >> (bVar6 & 0x1f) | uVar11 << 0x20 - (bVar6 & 0x1f);
      uVar13 = *(uint *)((int)local_50 + uVar8 + 0x14);
      uVar9 = uVar13 >> (bVar6 & 0x1f) | uVar12 << 0x20 - (bVar6 & 0x1f);
      uVar8 = *(uint *)((int)local_50 + uVar8 + 0x10) >> (bVar6 & 0x1f) |
              uVar13 << 0x20 - (bVar6 & 0x1f);
      uVar12 = (uint)(0xfffffffe < uVar8);
      uVar10 = uVar9 + uVar12;
      uVar12 = (uint)CARRY4(uVar9,uVar12);
      uVar13 = uVar14 + uVar12;
      uVar11 = (uVar11 >> (bVar6 & 0x1f) ^ 0x20000) + (uint)CARRY4(uVar14,uVar12);
      uVar12 = uVar11 >> 1;
      local_68 = uVar11 * -0x80000000 | uVar13 >> 1;
      uVar13 = uVar13 * -0x80000000 | uVar10 >> 1;
      uVar11 = ~(uint)(bVar5 == (bVar6 & 0x7f)) & (uVar10 * -0x80000000 | uVar8 + 1 >> 1);
    }
    uVar12 = (uint)((ushort)((ushort)bVar3 << 8 ^ 0x7f00) >> 8) * 0x10000 + 0x3fff0000 + uVar12;
  }
  *param_1 = uVar11;
  param_1[1] = uVar13;
  param_1[2] = local_68;
  param_1[3] = uVar12;
  return;
}

