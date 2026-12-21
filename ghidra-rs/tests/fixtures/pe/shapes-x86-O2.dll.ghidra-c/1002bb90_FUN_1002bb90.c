
float10 __cdecl FUN_1002bb90(uint param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  char cVar6;
  ushort uVar7;
  byte bVar8;
  char cVar9;
  char cVar10;
  uint uVar11;
  double dVar12;
  uint local_40 [12];
  
  if ((param_1 == 0 && param_3 == 0) && (param_2 == 0 && param_4 == 0)) {
    dVar12 = 0.0;
  }
  else {
    iVar1 = 0x1f;
    if (param_4 != 0) {
      for (; param_4 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_3 != 0) {
      for (; param_3 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar8 = (byte)iVar2 ^ 0x1f | 0x20;
    if (param_4 != 0) {
      bVar8 = (byte)iVar1 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar5 = (byte)iVar1 ^ 0x1f | 0x20;
    if (param_2 != 0) {
      bVar5 = (byte)iVar2 ^ 0x1f;
    }
    bVar5 = bVar5 + 0x40;
    if (param_3 != 0 || param_4 != 0) {
      bVar5 = bVar8;
    }
    bVar8 = bVar5 ^ 0x7f;
    if (bVar8 < 0x35) {
      bVar5 = 0x34 - bVar8;
      uVar3 = param_2 << (bVar5 & 0x1f) | param_1 >> 0x20 - (bVar5 & 0x1f);
      uVar11 = param_1 << (bVar5 & 0x1f);
      if ((bVar5 & 0x20) == 0) {
        uVar4 = uVar11;
      }
      else {
        uVar4 = 0;
        uVar3 = uVar11;
      }
      uVar3 = uVar3 ^ 0x100000;
    }
    else {
      cVar6 = '\0';
      for (uVar3 = param_2; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        cVar6 = cVar6 + '\x01';
      }
      cVar10 = '\0';
      for (uVar3 = param_1; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar6 = cVar6 + ' ';
      if (param_1 != 0) {
        cVar6 = cVar10;
      }
      cVar10 = '\0';
      for (uVar3 = param_3; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar9 = '\0';
      for (uVar3 = param_4; (uVar3 & 1) == 0; uVar3 = uVar3 >> 1 | 0x80000000) {
        cVar9 = cVar9 + '\x01';
      }
      cVar9 = cVar9 + ' ';
      if (param_3 != 0) {
        cVar9 = cVar10;
      }
      cVar10 = cVar9 + '@';
      if (param_1 != 0 || param_2 != 0) {
        cVar10 = cVar6;
      }
      local_40[1] = param_2;
      local_40[0] = param_1;
      local_40[4] = 0;
      local_40[5] = 0;
      local_40[6] = 0;
      local_40[7] = 0;
      uVar7 = CONCAT11('J' - bVar5,'J' - bVar5) & 0x7fff;
      local_40[2] = param_3;
      local_40[3] = param_4;
      bVar5 = (byte)uVar7;
      uVar4 = (uint)(bVar5 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_40 + uVar4 + 4);
      uVar11 = *(uint *)((int)local_40 + uVar4) >> (bVar5 & 0x1f) | uVar3 << 0x20 - (bVar5 & 0x1f);
      uVar3 = ((uVar3 >> (bVar5 & 0x1f) |
               *(int *)((int)local_40 + uVar4 + 8) << 0x20 - (bVar5 & 0x1f)) ^ 0x200000) +
              (uint)(0xfffffffe < uVar11);
      uVar4 = ~(uint)(cVar10 == (char)(uVar7 >> 8)) & (uVar3 * -0x80000000 | uVar11 + 1 >> 1);
      uVar3 = uVar3 >> 1;
    }
    dVar12 = (double)CONCAT44((uint)bVar8 * 0x100000 + 0x3ff00000 + uVar3,uVar4);
  }
  return (float10)dVar12;
}

