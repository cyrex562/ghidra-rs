
uint sqlite3AffinityType(byte *param_1,long param_2)

{
  uint uVar1;
  byte bVar2;
  byte *pbVar3;
  uint uVar4;
  char cVar5;
  byte *pbVar6;
  uint uVar7;
  int iVar8;
  int local_24;
  
  bVar2 = *param_1;
  if (bVar2 != 0) {
    pbVar6 = (byte *)0x0;
    uVar7 = 0;
    uVar4 = 0x43;
LAB_010a218c:
    param_1 = param_1 + 1;
    uVar1 = uVar7 << 8;
    uVar7 = (byte)sqlite3UpperToLower[bVar2] | uVar1;
    if ((int)uVar7 < 0x636c6f62) {
      if (uVar7 == 0x626c6f62) {
        if ((uVar4 != 0x45) && (uVar4 != 0x43)) goto LAB_010a21f8;
        bVar2 = *param_1;
        uVar4 = 0x41;
        pbVar3 = param_1;
        if (bVar2 != 0x28) {
          pbVar3 = pbVar6;
        }
        goto joined_r0x010a21f0;
      }
      if (uVar7 == 0x63686172) {
        uVar4 = 0x42;
        pbVar6 = param_1;
        goto LAB_010a2180;
      }
LAB_010a21f8:
      if (((uVar7 == 0x666c6f61 || uVar7 == 0x7265616c) || uVar7 == 0x646f7562) && (uVar4 == 0x43))
      {
        uVar4 = 0x45;
        goto LAB_010a2180;
      }
      if (((uint)(byte)sqlite3UpperToLower[bVar2] | uVar1 & 0xffffff) == 0x696e74) {
        uVar4 = 0x44;
        goto joined_r0x010a2224;
      }
    }
    else {
      if ((uVar7 != 0x636c6f62) && (uVar7 != 0x74657874)) goto LAB_010a21f8;
      uVar4 = 0x42;
    }
LAB_010a2180:
    bVar2 = *param_1;
    pbVar3 = pbVar6;
joined_r0x010a21f0:
    pbVar6 = pbVar3;
    if (bVar2 == 0) goto LAB_010a222c;
    goto LAB_010a218c;
  }
  uVar4 = 0x43;
joined_r0x010a2224:
  if (param_2 == 0) {
    return uVar4;
  }
  goto LAB_010a2268;
LAB_010a222c:
  if (param_2 == 0) {
    return uVar4;
  }
  local_24 = 0;
  if (uVar4 < 0x43) {
    if (pbVar6 == (byte *)0x0) {
      cVar5 = '\x05';
      goto LAB_010a226c;
    }
    uVar7 = (uint)*pbVar6;
    if (*pbVar6 != 0) {
      do {
        if (0xfffffff5 < uVar7 - 0x3a) {
          sqlite3GetInt32(pbVar6,&local_24);
          iVar8 = local_24 + 3;
          if (-1 < local_24) {
            iVar8 = local_24;
          }
          iVar8 = iVar8 >> 2;
          if (0xfd < iVar8) {
            iVar8 = 0xfe;
          }
          cVar5 = (char)iVar8 + '\x01';
          goto LAB_010a226c;
        }
        pbVar6 = pbVar6 + 1;
        uVar7 = (uint)*pbVar6;
      } while (uVar7 != 0);
    }
  }
LAB_010a2268:
  cVar5 = '\x01';
LAB_010a226c:
  *(char *)(param_2 + 10) = cVar5;
  return uVar4;
}

