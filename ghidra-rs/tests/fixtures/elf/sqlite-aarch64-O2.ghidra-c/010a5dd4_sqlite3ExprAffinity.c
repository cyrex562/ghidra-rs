
byte sqlite3ExprAffinity(byte *param_1)

{
  uint uVar1;
  byte bVar2;
  short sVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  byte *pbVar7;
  long lVar8;
  
  do {
    for (; (*(uint *)(param_1 + 4) & 0x21000) != 0; param_1 = *(byte **)(param_1 + 0x10)) {
    }
    bVar2 = *param_1;
    if (bVar2 == 0xaf) {
      bVar2 = param_1[2];
    }
    if (bVar2 < 0xa8) {
      if (bVar2 != 0x89) {
        if (bVar2 != 0x24) {
          if (bVar2 != 0xa6) goto LAB_010a5e9c;
          goto LAB_010a5e70;
        }
        pbVar7 = *(byte **)(param_1 + 8);
        bVar2 = *pbVar7;
        if (bVar2 == 0) {
          return 0x43;
        }
        uVar6 = 0;
        bVar5 = 0x43;
        break;
      }
      lVar8 = *(long *)(*(long *)(param_1 + 0x20) + 0x20);
    }
    else if (bVar2 == 0xb0) {
      lVar8 = *(long *)(param_1 + 0x20);
    }
    else {
      if (bVar2 != 0xb1) {
        if (bVar2 == 0xa8) {
LAB_010a5e70:
          lVar8 = *(long *)(param_1 + 0x40);
          if (lVar8 != 0) {
            sVar3 = *(short *)(param_1 + 0x30);
            if (((long)sVar3 < 0) || (*(short *)(lVar8 + 0x36) <= sVar3)) {
              return 0x44;
            }
            return *(byte *)(*(long *)(lVar8 + 8) + (long)sVar3 * 0x10 + 9);
          }
        }
LAB_010a5e9c:
        return param_1[1];
      }
      lVar8 = *(long *)(*(long *)(*(long *)(param_1 + 0x10) + 0x20) + 0x20) +
              (long)(int)*(short *)(param_1 + 0x30) * 0x18;
    }
    param_1 = *(byte **)(lVar8 + 8);
  } while( true );
LAB_010a5f24:
  pbVar7 = pbVar7 + 1;
  uVar1 = uVar6 << 8;
  uVar6 = (byte)sqlite3UpperToLower[bVar2] | uVar1;
  bVar4 = 0x42;
  if ((int)uVar6 < 0x636c6f62) {
    if (uVar6 == 0x626c6f62) {
      bVar4 = 0x41;
      if ((bVar5 != 0x43) && (bVar5 != 0x45)) goto LAB_010a5f74;
    }
    else if (uVar6 != 0x63686172) {
LAB_010a5f74:
      if (((uVar6 == 0x666c6f61 || uVar6 == 0x7265616c) || uVar6 == 0x646f7562) && (bVar5 == 0x43))
      {
        bVar4 = 0x45;
      }
      else {
        bVar4 = bVar5;
        if (((uint)(byte)sqlite3UpperToLower[bVar2] | uVar1 & 0xffffff) == 0x696e74) {
          return 0x44;
        }
      }
    }
  }
  else if ((uVar6 != 0x636c6f62) && (uVar6 != 0x74657874)) goto LAB_010a5f74;
  bVar2 = *pbVar7;
  bVar5 = bVar4;
  if (bVar2 == 0) {
    return bVar4;
  }
  goto LAB_010a5f24;
}

