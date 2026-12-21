
float10 __cdecl FUN_1002b6a0(uint param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  char cVar2;
  char cVar3;
  int iVar4;
  uint uVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  ushort uVar13;
  uint uVar14;
  float10 fVar15;
  uint local_60 [20];
  
  fVar15 = (float10)0;
  if ((param_1 != 0 || param_3 != 0) || (param_2 != 0 || param_4 != 0)) {
    iVar4 = 0x1f;
    if (param_3 != 0) {
      for (; param_3 >> iVar4 == 0; iVar4 = iVar4 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_4 != 0) {
      for (; param_4 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar6 = (byte)iVar4 ^ 0x1f | 0x20;
    if (param_4 != 0) {
      bVar6 = (byte)iVar1 ^ 0x1f;
    }
    iVar4 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> iVar4 == 0; iVar4 = iVar4 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar8 = (byte)iVar4 ^ 0x1f | 0x20;
    if (param_2 != 0) {
      bVar8 = (byte)iVar1 ^ 0x1f;
    }
    bVar8 = bVar8 + 0x40;
    if (param_3 != 0 || param_4 != 0) {
      bVar8 = bVar6;
    }
    if ((bVar8 ^ 0x7f) < 0x40) {
      local_60[0xe] = param_3;
      bVar6 = bVar8 ^ 0x40;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      local_60[0xc] = param_1;
      local_60[0xd] = param_2;
      iVar4 = (int)(char)-(bVar6 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_60 + iVar4 + 0x30);
      uVar12 = *(uint *)((int)local_60 + iVar4 + 0x34);
      uVar13 = (ushort)(*(int *)((int)local_60 + iVar4 + 0x38) << (bVar6 & 0x1f)) |
               (ushort)(uVar12 >> 0x20 - (bVar6 & 0x1f));
      uVar11 = uVar12 << (bVar6 & 0x1f) | uVar9 >> 0x20 - (bVar6 & 0x1f);
      uVar9 = uVar9 << (bVar6 & 0x1f);
    }
    else {
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      cVar3 = '\0';
      for (uVar9 = param_2; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      bVar6 = 0;
      for (uVar9 = param_1; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        bVar6 = bVar6 + 1;
      }
      bVar7 = cVar3 + 0x20;
      if (param_1 != 0) {
        bVar7 = bVar6;
      }
      cVar3 = '\0';
      for (uVar9 = param_4; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar2 = '\0';
      for (uVar9 = param_3; (uVar9 & 1) == 0; uVar9 = uVar9 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      cVar3 = cVar3 + ' ';
      if (param_3 != 0) {
        cVar3 = cVar2;
      }
      local_60[0] = param_1;
      bVar6 = cVar3 + 0x40;
      if (param_1 != 0 || param_2 != 0) {
        bVar6 = bVar7;
      }
      bVar7 = bVar8 ^ 0x3f;
      local_60[1] = param_2;
      local_60[2] = param_3;
      local_60[3] = param_4;
      uVar14 = (uint)(bVar7 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_60 + uVar14 + 8);
      uVar12 = *(uint *)((int)local_60 + uVar14 + 4);
      uVar11 = uVar12 >> (bVar7 & 0x1f) | uVar9 << 0x20 - (bVar7 & 0x1f);
      uVar5 = *(uint *)((int)local_60 + uVar14) >> (bVar7 & 0x1f) | uVar12 << 0x20 - (bVar7 & 0x1f);
      uVar12 = (uint)(0xfffffffe < uVar5);
      uVar10 = uVar11 + uVar12;
      uVar12 = (uVar9 >> (bVar7 & 0x1f) |
               *(int *)((int)local_60 + uVar14 + 0xc) << 0x20 - (bVar7 & 0x1f)) +
               (uint)CARRY4(uVar11,uVar12);
      uVar11 = uVar12 * -0x80000000 | uVar10 >> 1;
      uVar9 = ~(uint)(bVar6 == (bVar7 & 0x7f)) & (uVar10 * -0x80000000 | uVar5 + 1 >> 1);
      uVar13 = (ushort)((uVar12 & 0xffff) >> 1);
    }
    fVar15 = (float10)CONCAT28((bVar8 ^ 0x7f) + 0x3fff + uVar13,
                               CONCAT44(uVar11,uVar9) | 0x8000000000000000);
  }
  return fVar15;
}

