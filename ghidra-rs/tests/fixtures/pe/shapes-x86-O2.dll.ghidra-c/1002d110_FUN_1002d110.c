
float10 __cdecl FUN_1002d110(uint param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  char cVar2;
  ushort uVar4;
  uint uVar3;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  char cVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  ushort uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  float10 fVar16;
  uint local_60 [20];
  
  fVar16 = (float10)0;
  if ((param_1 != 0 || param_3 != 0) || (param_2 != 0 || param_4 != 0)) {
    uVar3 = (int)param_4 >> 0x1f;
    local_60[0] = (param_1 ^ uVar3) - uVar3;
    uVar10 = (uint)((param_1 ^ uVar3) < uVar3);
    uVar9 = (param_2 ^ uVar3) - uVar3;
    local_60[1] = uVar9 - uVar10;
    uVar10 = (uint)((param_2 ^ uVar3) < uVar3 || uVar9 < uVar10);
    uVar9 = (param_3 ^ uVar3) - uVar3;
    local_60[2] = uVar9 - uVar10;
    local_60[3] = ((param_4 ^ uVar3) - uVar3) - (uint)((param_3 ^ uVar3) < uVar3 || uVar9 < uVar10);
    iVar13 = 0x1f;
    if (local_60[2] != 0) {
      for (; local_60[2] >> iVar13 == 0; iVar13 = iVar13 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_60[3] != 0) {
      for (; local_60[3] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar5 = (byte)iVar13 ^ 0x1f | 0x20;
    if (local_60[3] != 0) {
      bVar5 = (byte)iVar1 ^ 0x1f;
    }
    iVar13 = 0x1f;
    if (local_60[0] != 0) {
      for (; local_60[0] >> iVar13 == 0; iVar13 = iVar13 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (local_60[1] != 0) {
      for (; local_60[1] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    bVar7 = (byte)iVar13 ^ 0x1f | 0x20;
    if (local_60[1] != 0) {
      bVar7 = (byte)iVar1 ^ 0x1f;
    }
    bVar7 = bVar7 + 0x40;
    if (local_60[2] != 0 || local_60[3] != 0) {
      bVar7 = bVar5;
    }
    if ((bVar7 ^ 0x7f) < 0x40) {
      local_60[0xd] = local_60[1];
      local_60[0xe] = local_60[2];
      bVar5 = bVar7 ^ 0x40;
      local_60[8] = 0;
      local_60[9] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      uVar10 = (ushort)(CONCAT11(bVar7,bVar5 >> 3) ^ 0x7f00) & 0xffffff0c;
      local_60[0xc] = local_60[0];
      uVar4 = (ushort)(uVar10 >> 8);
      iVar13 = (int)(char)-(char)uVar10;
      uVar10 = *(uint *)((int)local_60 + iVar13 + 0x30);
      uVar9 = *(uint *)((int)local_60 + iVar13 + 0x34);
      uVar12 = (ushort)(*(int *)((int)local_60 + iVar13 + 0x38) << (bVar5 & 0x1f)) |
               (ushort)(uVar9 >> 0x20 - (bVar5 & 0x1f));
      uVar9 = uVar9 << (bVar5 & 0x1f) | uVar10 >> 0x20 - (bVar5 & 0x1f);
      uVar10 = uVar10 << (bVar5 & 0x1f);
    }
    else {
      cVar2 = '\0';
      for (uVar10 = param_2; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      bVar5 = 0;
      for (uVar10 = param_1; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        bVar5 = bVar5 + 1;
      }
      bVar6 = cVar2 + 0x20;
      if (param_1 != 0) {
        bVar6 = bVar5;
      }
      cVar2 = '\0';
      for (uVar10 = param_3; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar2 = cVar2 + '\x01';
      }
      cVar8 = '\0';
      for (uVar10 = param_4; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
        cVar8 = cVar8 + '\x01';
      }
      cVar8 = cVar8 + ' ';
      if (param_3 != 0) {
        cVar8 = cVar2;
      }
      bVar5 = cVar8 + 0x40;
      if (param_1 != 0 || param_2 != 0) {
        bVar5 = bVar6;
      }
      bVar6 = bVar7 ^ 0x3f;
      local_60[4] = 0;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[7] = 0;
      uVar3 = (uint)(bVar6 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_60 + uVar3 + 8);
      uVar9 = *(uint *)((int)local_60 + uVar3 + 4);
      uVar14 = uVar9 >> (bVar6 & 0x1f) | uVar10 << 0x20 - (bVar6 & 0x1f);
      uVar11 = *(uint *)((int)local_60 + uVar3) >> (bVar6 & 0x1f) | uVar9 << 0x20 - (bVar6 & 0x1f);
      uVar4 = (ushort)(bVar7 ^ 0x7f);
      uVar9 = (uint)(0xfffffffe < uVar11);
      uVar15 = uVar14 + uVar9;
      uVar10 = (uVar10 >> (bVar6 & 0x1f) |
               *(int *)((int)local_60 + uVar3 + 0xc) << 0x20 - (bVar6 & 0x1f)) +
               (uint)CARRY4(uVar14,uVar9);
      uVar9 = uVar10 * -0x80000000 | uVar15 >> 1;
      uVar12 = (ushort)((uVar10 & 0xffff) >> 1);
      uVar10 = ~(uint)(bVar5 == (bVar6 & 0x7f)) & (uVar15 * -0x80000000 | uVar11 + 1 >> 1);
    }
    fVar16 = (float10)CONCAT28((ushort)(param_4 >> 0x10) & 0x8000 | uVar4 + 0x3fff + uVar12,
                               CONCAT44(uVar9,uVar10) | 0x8000000000000000);
  }
  return fVar16;
}

