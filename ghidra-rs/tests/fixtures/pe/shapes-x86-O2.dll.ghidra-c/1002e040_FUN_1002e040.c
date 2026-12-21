
undefined8 __cdecl FUN_1002e040(uint param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  int iVar2;
  char cVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  char cVar9;
  char cVar10;
  byte bVar11;
  ushort uVar12;
  uint local_40 [4];
  undefined1 local_30 [16];
  
  uVar5 = param_2 | param_4;
  if ((param_1 != 0 || param_3 != 0) || uVar5 != 0) {
    uVar8 = (int)param_4 >> 0x1f;
    local_40[0] = (param_1 ^ uVar8) - uVar8;
    uVar5 = (uint)((param_1 ^ uVar8) < uVar8);
    uVar6 = (param_2 ^ uVar8) - uVar8;
    local_40[1] = uVar6 - uVar5;
    uVar5 = (uint)((param_2 ^ uVar8) < uVar8 || uVar6 < uVar5);
    uVar6 = (param_3 ^ uVar8) - uVar8;
    local_40[2] = uVar6 - uVar5;
    local_40[3] = ((param_4 ^ uVar8) - uVar8) - (uint)((param_3 ^ uVar8) < uVar8 || uVar6 < uVar5);
    iVar1 = 0x1f;
    if (local_40[2] != 0) {
      for (; local_40[2] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar6 = param_4 >> 0x10 & 0x8000;
    iVar2 = 0x1f;
    if (local_40[3] != 0) {
      for (; local_40[3] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar4 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[3] != 0) {
      bVar4 = (byte)iVar2 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (local_40[0] != 0) {
      for (; local_40[0] >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (local_40[1] != 0) {
      for (; local_40[1] >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar11 = (byte)iVar1 ^ 0x1f | 0x20;
    if (local_40[1] != 0) {
      bVar11 = (byte)iVar2 ^ 0x1f;
    }
    bVar11 = bVar11 + 0x40;
    if (local_40[2] != 0 || local_40[3] != 0) {
      bVar11 = bVar4;
    }
    bVar4 = bVar11 ^ 0x7f;
    if (bVar4 < 0xb) {
      uVar5 = local_40[0] << (10 - bVar4 & 0x1f) ^ 0x400;
    }
    else {
      cVar9 = '\0';
      for (uVar5 = param_2; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar9 = cVar9 + '\x01';
      }
      cVar10 = '\0';
      for (uVar5 = param_1; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar9 = cVar9 + ' ';
      if (param_1 != 0) {
        cVar9 = cVar10;
      }
      cVar10 = '\0';
      for (; (param_4 & 1) == 0; param_4 = param_4 >> 1 | 0x80000000) {
        cVar10 = cVar10 + '\x01';
      }
      cVar3 = '\0';
      for (uVar5 = param_3; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar10 = cVar10 + ' ';
      if (param_3 != 0) {
        cVar10 = cVar3;
      }
      cVar10 = cVar10 + '@';
      if (param_1 != 0 || param_2 != 0) {
        cVar10 = cVar9;
      }
      bVar7 = 0x74 - bVar11;
      uVar5 = CONCAT11(bVar7,bVar7) & 0xffffff7f;
      uVar12 = CONCAT11((byte)(uVar5 >> 8) >> 3,cVar10 == (char)uVar5) & 0xcff;
      local_30 = (undefined1  [16])0x0;
      uVar5 = (uint)(uVar12 >> 8);
      param_3 = *(uint *)((int)local_40 + uVar5) >> (bVar7 & 0x1f) |
                *(int *)((int)local_40 + uVar5 + 4) << 0x20 - (bVar7 & 0x1f);
      if (0xf < bVar4) {
        uVar5 = uVar6 | 0x7c00;
        goto LAB_1002e1d2;
      }
      uVar5 = ~(uVar12 & 0xff) & ((param_3 ^ 0x800) + 1 & 0xffff) >> 1;
    }
    uVar5 = uVar5 + (uint)(byte)(0x8e - bVar11) * 0x400;
    param_3 = uVar6 | uVar5;
  }
LAB_1002e1d2:
  return CONCAT44(param_3,uVar5);
}

