
/* WARNING: Type propagation algorithm not settling */

____u8 sqlite3FindFunction(long param_1,c_char *param_2,int param_3,uint param_4,char param_5)

{
  uint *puVar1;
  byte bVar2;
  char cVar3;
  uint uVar4;
  bool bVar5;
  int iVar6;
  usize uVar7;
  undefined1 *puVar8;
  undefined8 uVar9;
  ____u8 puVar10;
  uint uVar11;
  byte *pbVar12;
  uint uVar13;
  ulong uVar14;
  byte *pbVar15;
  ____u8 puVar16;
  ____u8 puVar17;
  uint uVar18;
  
  if (param_2 == (c_char *)0x0) {
    uVar18 = 0;
  }
  else {
    uVar7 = strlen(param_2);
    uVar18 = (uint)uVar7 & 0x3fffffff;
  }
  puVar1 = (uint *)(param_1 + 0x248);
  if (*(long *)(param_1 + 600) == 0) {
    uVar11 = *(uint *)(param_1 + 0x24c);
  }
  else {
    bVar2 = *param_2;
    if (bVar2 == 0) {
      uVar11 = 0;
    }
    else {
      uVar11 = 0;
      pbVar15 = param_2;
      do {
        pbVar15 = pbVar15 + 1;
        uVar14 = (ulong)bVar2;
        bVar2 = *pbVar15;
        uVar11 = (uVar11 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
      } while (bVar2 != 0);
    }
    uVar13 = *puVar1;
    uVar4 = 0;
    if (uVar13 != 0) {
      uVar4 = uVar11 / uVar13;
    }
    puVar1 = (uint *)(*(long *)(param_1 + 600) + (ulong)(uVar11 - uVar4 * uVar13) * 0x10);
    uVar11 = *puVar1;
  }
  if (uVar11 != 0) {
    puVar8 = (undefined1 *)(puVar1 + 2);
LAB_01046838:
    puVar8 = *(undefined1 **)puVar8;
    uVar11 = uVar11 - 1;
    pbVar15 = *(byte **)((long)puVar8 + 0x18);
    pbVar12 = param_2;
    do {
      bVar2 = *pbVar15;
      if (bVar2 == *pbVar12) {
        if (bVar2 == 0) goto LAB_01046738;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar12]) goto LAB_0104687c;
      pbVar15 = pbVar15 + 1;
      pbVar12 = pbVar12 + 1;
    } while( true );
  }
  puVar8 = findElementWithHash_nullElement;
LAB_01046738:
  puVar10 = *(____u8 *)((long)puVar8 + 0x10);
  if (puVar10 == (____u8)0x0) {
    if (param_5 == '\0') {
      puVar17 = (____u8)0x0;
      goto LAB_01046928;
    }
    goto LAB_010467f0;
  }
  puVar16 = (____u8)0x0;
  uVar11 = 0;
  do {
    if (param_3 == (char)*puVar10) {
      uVar13 = 4;
LAB_01046784:
      if ((*(uint *)(puVar10 + 4) & 3) == (param_4 & 0xff)) {
        uVar13 = uVar13 | 2;
      }
      else {
        uVar13 = ((*(uint *)(puVar10 + 4) & param_4 & 0xff) >> 1 & 1) + uVar13;
      }
    }
    else if (param_3 == -2) {
      uVar13 = 0;
      if (*(long *)(puVar10 + 0x18) != 0) {
        uVar13 = 6;
      }
    }
    else {
      if ((char)*puVar10 < 0) {
        uVar13 = 1;
        goto LAB_01046784;
      }
      uVar13 = 0;
    }
    puVar17 = puVar10;
    if (uVar13 <= uVar11) {
      puVar17 = puVar16;
    }
    puVar10 = *(____u8 *)(puVar10 + 0x10);
    if (uVar13 <= uVar11) {
      uVar13 = uVar11;
    }
    puVar16 = puVar17;
    uVar11 = uVar13;
  } while (puVar10 != (____u8)0x0);
  if (param_5 != '\0') goto LAB_010467d0;
  if ((puVar17 != (____u8)0x0) && ((*(byte *)(param_1 + 0x2c) >> 1 & 1) == 0)) {
    bVar5 = false;
    goto LAB_010469ac;
  }
LAB_01046928:
  puVar10 = (____u8)(&sqlite3BuiltinFunctions)
                    [(uVar18 + (byte)sqlite3UpperToLower[*param_2]) % 0x17];
  bVar5 = false;
  if (puVar10 != (____u8)0x0) {
LAB_0104695c:
    pbVar15 = *(byte **)(puVar10 + 0x38);
    pbVar12 = param_2;
    do {
      bVar2 = *pbVar15;
      if (bVar2 == *pbVar12) {
        if (bVar2 == 0) {
          puVar16 = puVar17;
          uVar11 = 0;
          goto LAB_010469ec;
        }
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar12]) goto LAB_01046998;
      pbVar15 = pbVar15 + 1;
      pbVar12 = pbVar12 + 1;
    } while( true );
  }
  goto LAB_010469a8;
LAB_0104687c:
  if (uVar11 == 0) goto code_r0x01046880;
  goto LAB_01046838;
code_r0x01046880:
  puVar8 = findElementWithHash_nullElement;
  goto LAB_01046738;
LAB_01046998:
  puVar10 = *(____u8 *)(puVar10 + 0x40);
  if (puVar10 == (____u8)0x0) goto code_r0x010469a0;
  goto LAB_0104695c;
code_r0x010469a0:
  uVar13 = 0;
  goto LAB_010467d0;
  while( true ) {
    puVar17 = puVar10;
    if (uVar13 <= uVar11) {
      puVar17 = puVar16;
    }
    puVar10 = *(____u8 *)(puVar10 + 0x10);
    if (uVar13 <= uVar11) {
      uVar13 = uVar11;
    }
    puVar16 = puVar17;
    uVar11 = uVar13;
    if (puVar10 == (____u8)0x0) break;
LAB_010469ec:
    if (param_3 == (char)*puVar10) {
      uVar13 = 4;
LAB_010469fc:
      if ((*(uint *)(puVar10 + 4) & 3) == (param_4 & 0xff)) {
        uVar13 = uVar13 | 2;
      }
      else {
        uVar13 = ((*(uint *)(puVar10 + 4) & param_4 & 0xff) >> 1 & 1) + uVar13;
      }
    }
    else if (param_3 == -2) {
      uVar13 = 0;
      if (*(long *)(puVar10 + 0x18) != 0) {
        uVar13 = 6;
      }
    }
    else {
      if ((char)*puVar10 < 0) {
        uVar13 = 1;
        goto LAB_010469fc;
      }
      uVar13 = 0;
    }
  }
LAB_010467d0:
  bVar5 = param_5 != '\0';
  if ((param_5 == '\0') || (5 < uVar13)) {
LAB_010469a8:
    if (puVar17 == (____u8)0x0) {
      return (____u8)0x0;
    }
LAB_010469ac:
    if (bVar5) {
      return puVar17;
    }
    if (*(long *)(puVar17 + 0x18) == 0) {
      return (____u8)0x0;
    }
    return puVar17;
  }
LAB_010467f0:
  if (param_1 == 0) {
    puVar10 = (____u8)sqlite3Malloc(uVar18 + 0x49);
  }
  else {
    puVar10 = (____u8)sqlite3DbMallocRawNN(param_1,uVar18 + 0x49);
  }
  if (puVar10 == (____u8)0x0) {
    return (____u8)0x0;
  }
  fastMemset(puVar10,0,(ulong)(uVar18 + 0x49));
  puVar17 = puVar10 + 0x48;
  *puVar10 = (u8)param_3;
  *(____u8 *)(puVar10 + 0x38) = puVar17;
  *(uint *)(puVar10 + 4) = param_4 & 0xff;
  memcpyFast(puVar10 + 0x48,param_2,(ulong)(uVar18 + 1));
  bVar2 = puVar10[0x48];
  if (bVar2 != 0) {
    pbVar15 = puVar10 + 0x49;
    do {
      uVar14 = (ulong)bVar2;
      bVar2 = *pbVar15;
      pbVar15[-1] = sqlite3UpperToLower[uVar14];
      pbVar15 = pbVar15 + 1;
    } while (bVar2 != 0);
    puVar17 = *(____u8 *)(puVar10 + 0x38);
  }
  puVar17 = (____u8)sqlite3HashInsert(param_1 + 0x248,puVar17,puVar10);
  if (puVar17 != puVar10) {
    *(____u8 *)(puVar10 + 0x10) = puVar17;
    return puVar10;
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,puVar10);
    cVar3 = *(char *)(param_1 + 99);
    goto joined_r0x01046ad4;
  }
  if (puVar10 < *(____u8 *)(param_1 + 0x1e8)) {
    if (puVar10 < *(____u8 *)(param_1 + 0x1d8)) {
      if (puVar10 < *(____u8 *)(param_1 + 0x1e0)) goto LAB_01046a84;
      uVar9 = *(undefined8 *)(param_1 + 0x1c0);
      *(____u8 *)(param_1 + 0x1c0) = puVar10;
    }
    else {
      uVar9 = *(undefined8 *)(param_1 + 0x1d0);
      *(____u8 *)(param_1 + 0x1d0) = puVar10;
    }
    *(undefined8 *)puVar10 = uVar9;
    cVar3 = *(char *)(param_1 + 99);
  }
  else {
LAB_01046a84:
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(puVar10);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar10);
    cVar3 = *(char *)(param_1 + 99);
  }
joined_r0x01046ad4:
  if ((cVar3 == '\0') && (*(char *)(param_1 + 100) == '\0')) {
    *(undefined1 *)(param_1 + 99) = 1;
    if (0 < *(int *)(param_1 + 0xdc)) {
      *(undefined4 *)(param_1 + 400) = 1;
    }
    *(undefined2 *)(param_1 + 0x19c) = 0;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
    if (*(long *)(param_1 + 0x158) != 0) {
      *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
      return (____u8)0x0;
    }
  }
  return (____u8)0x0;
}

