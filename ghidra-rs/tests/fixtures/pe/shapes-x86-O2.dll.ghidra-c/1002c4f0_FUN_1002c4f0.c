
undefined8 __cdecl FUN_1002c4f0(uint param_1,uint param_2,uint param_3,uint param_4)

{
  int iVar1;
  int iVar2;
  char cVar3;
  uint uVar4;
  uint uVar5;
  char cVar6;
  uint uVar7;
  byte bVar8;
  char cVar9;
  uint local_3c [3];
  undefined1 local_30 [16];
  
  if ((param_1 == 0 && param_3 == 0) && (param_2 == 0 && param_4 == 0)) {
    uVar5 = 0;
  }
  else {
    iVar1 = 0x1f;
    if (param_3 != 0) {
      for (; param_3 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar5 = 0x1f;
    if (param_4 != 0) {
      for (; param_4 >> uVar5 == 0; uVar5 = uVar5 - 1) {
      }
    }
    uVar4 = (uint)(byte)((byte)iVar1 ^ 0x1f | 0x20);
    if (param_4 != 0) {
      uVar4 = uVar5 ^ 0x1f;
    }
    iVar1 = 0x1f;
    if (param_2 != 0) {
      for (; param_2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    iVar2 = 0x1f;
    if (param_1 != 0) {
      for (; param_1 >> iVar2 == 0; iVar2 = iVar2 + -1) {
      }
    }
    bVar8 = (byte)iVar2 ^ 0x1f | 0x20;
    if (param_2 != 0) {
      bVar8 = (byte)iVar1 ^ 0x1f;
    }
    uVar7 = (uint)(byte)(bVar8 + 0x40);
    if (param_3 != 0 || param_4 != 0) {
      uVar7 = uVar4;
    }
    bVar8 = (byte)uVar7;
    if (10 < (bVar8 ^ 0x7f)) {
      cVar9 = '\0';
      for (uVar5 = param_2; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar9 = cVar9 + '\x01';
      }
      cVar6 = '\0';
      for (uVar5 = param_1; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar6 = cVar6 + '\x01';
      }
      cVar9 = cVar9 + ' ';
      if (param_1 != 0) {
        cVar9 = cVar6;
      }
      cVar6 = '\0';
      for (uVar5 = param_4; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar6 = cVar6 + '\x01';
      }
      cVar3 = '\0';
      for (uVar5 = param_3; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        cVar3 = cVar3 + '\x01';
      }
      cVar6 = cVar6 + ' ';
      if (param_3 != 0) {
        cVar6 = cVar3;
      }
      cVar6 = cVar6 + '@';
      if (param_1 != 0 || param_2 != 0) {
        cVar6 = cVar9;
      }
      local_3c[1] = param_3;
      local_30 = (undefined1  [16])0x0;
      local_3c[0] = param_2;
      uVar5 = CONCAT11('t' - bVar8,'t' - bVar8) & 0xffffff7f;
      param_1 = CONCAT31((int3)(param_2 >> 8),cVar6 == (char)uVar5);
      local_3c[2] = param_4;
      uVar5 = *(uint *)((int)local_3c + (uint)((byte)(uVar5 >> 8) >> 3 & 0xc));
      if (0xf < (bVar8 ^ 0x7f)) goto LAB_1002c63d;
    }
    param_1 = (uint)(byte)(0x8e - bVar8) << 10;
    uVar5 = uVar7;
  }
LAB_1002c63d:
  return CONCAT44(uVar5,param_1);
}

