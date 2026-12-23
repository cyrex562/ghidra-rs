
byte FUN_140077ab0(byte *param_1,longlong param_2)

{
  byte *pbVar1;
  byte bVar2;
  byte *pbVar3;
  uint uVar4;
  char cVar5;
  int iVar6;
  uint uVar7;
  byte bVar8;
  uint local_1c;
  
  bVar8 = *param_1;
  if (bVar8 == 0) {
    bVar2 = 0x43;
    if (param_2 == 0) {
      return 0x43;
    }
LAB_140077c11:
    cVar5 = '\x01';
    goto LAB_140077c14;
  }
  pbVar3 = (byte *)0x0;
  bVar2 = 0x43;
  uVar7 = 0;
LAB_140077af3:
  param_1 = param_1 + 1;
  uVar4 = uVar7 << 8;
  uVar7 = (byte)(&DAT_1400fd2b0)[bVar8] | uVar4;
  if ((int)uVar7 < 0x636c6f62) {
    if (uVar7 == 0x626c6f62) {
      if ((bVar2 != 0x45) && (bVar2 != 0x43)) goto LAB_140077b70;
      bVar8 = *param_1;
      if (bVar8 == 0x28) {
        pbVar3 = param_1;
      }
      bVar2 = 0x41;
      goto LAB_140077ae6;
    }
    if (uVar7 == 0x63686172) {
      bVar2 = 0x42;
      pbVar3 = param_1;
      goto LAB_140077ae2;
    }
LAB_140077b70:
    if (uVar7 != 0x646f7562 && (uVar7 != 0x666c6f61 && uVar7 != 0x7265616c) || bVar2 != 0x43) {
      if (((uint)(byte)(&DAT_1400fd2b0)[bVar8] | uVar4 & 0xffffff) != 0x696e74) goto LAB_140077ae2;
      bVar2 = 0x44;
      if (param_2 == 0) {
        return 0x44;
      }
      goto LAB_140077c11;
    }
    bVar2 = 0x45;
  }
  else {
    if ((uVar7 != 0x636c6f62) && (uVar7 != 0x74657874)) goto LAB_140077b70;
    bVar2 = 0x42;
  }
LAB_140077ae2:
  bVar8 = *param_1;
LAB_140077ae6:
  if (bVar8 == 0) goto LAB_140077bc8;
  goto LAB_140077af3;
LAB_140077bc8:
  if (param_2 == 0) {
    return bVar2;
  }
  local_1c = 0;
  cVar5 = '\x01';
  if (bVar2 < 0x43) {
    if (pbVar3 == (byte *)0x0) {
      cVar5 = '\x05';
    }
    else {
      bVar8 = *pbVar3;
      while (bVar8 != 0) {
        if (0xf5 < (byte)(bVar8 - 0x3a)) {
          FUN_14004f7b0(pbVar3,&local_1c);
          uVar7 = local_1c + 3;
          if (-1 < (int)local_1c) {
            uVar7 = local_1c;
          }
          iVar6 = 0xfe;
          if ((int)uVar7 >> 2 < 0xfe) {
            iVar6 = (int)uVar7 >> 2;
          }
          cVar5 = (char)iVar6 + '\x01';
          break;
        }
        pbVar1 = pbVar3 + 1;
        pbVar3 = pbVar3 + 1;
        bVar8 = *pbVar1;
      }
    }
  }
LAB_140077c14:
  *(char *)(param_2 + 0xd) = cVar5;
  return bVar2;
}

