
undefined8 sqlite3VtabCallCreate(long param_1,ulong param_2,undefined8 param_3,undefined8 *param_4)

{
  uint *puVar1;
  undefined8 *puVar2;
  uint uVar3;
  byte bVar4;
  int iVar5;
  uint uVar6;
  long lVar7;
  undefined8 uVar8;
  ulong uVar9;
  byte *pbVar10;
  long lVar11;
  long *plVar12;
  undefined1 *puVar13;
  uint uVar14;
  ulong uVar15;
  byte *pbVar16;
  byte *pbVar17;
  long *plVar18;
  
  lVar7 = sqlite3FindTable(param_1,param_3,
                           *(undefined8 *)
                            (*(long *)(param_1 + 0x20) +
                            (-(param_2 >> 0x1f & 1) & 0xffffffe000000000 |
                            (param_2 & 0xffffffff) << 5)));
  puVar1 = (uint *)(param_1 + 0x218);
  pbVar10 = (byte *)**(undefined8 **)(lVar7 + 0x48);
  if (*(long *)(param_1 + 0x228) == 0) {
    uVar14 = *(uint *)(param_1 + 0x21c);
  }
  else {
    bVar4 = *pbVar10;
    if (bVar4 == 0) {
      uVar14 = 0;
    }
    else {
      uVar14 = 0;
      pbVar16 = pbVar10;
      do {
        pbVar16 = pbVar16 + 1;
        uVar15 = (ulong)bVar4;
        bVar4 = *pbVar16;
        uVar14 = (uVar14 + (byte)sqlite3UpperToLower[uVar15]) * -0x61c8864f;
      } while (bVar4 != 0);
    }
    uVar3 = *puVar1;
    uVar6 = 0;
    if (uVar3 != 0) {
      uVar6 = uVar14 / uVar3;
    }
    puVar1 = (uint *)(*(long *)(param_1 + 0x228) + (ulong)(uVar14 - uVar6 * uVar3) * 0x10);
    uVar14 = *puVar1;
  }
  if (uVar14 != 0) {
    puVar13 = (undefined1 *)(puVar1 + 2);
LAB_010730b8:
    puVar13 = *(undefined1 **)puVar13;
    uVar14 = uVar14 - 1;
    pbVar16 = *(byte **)((long)puVar13 + 0x18);
    pbVar17 = pbVar10;
    do {
      bVar4 = *pbVar16;
      if (bVar4 == *pbVar17) {
        if (bVar4 == 0) goto LAB_01073008;
      }
      else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar17]) goto LAB_010730fc;
      pbVar16 = pbVar16 + 1;
      pbVar17 = pbVar17 + 1;
    } while( true );
  }
  puVar13 = findElementWithHash_nullElement;
LAB_01073008:
  plVar12 = *(long **)((long)puVar13 + 0x10);
  if (plVar12 == (long *)0x0) {
LAB_01073060:
    uVar8 = sqlite3MPrintf(param_1,"no such module: %s");
    *param_4 = uVar8;
    return 1;
  }
  lVar11 = *(long *)(*plVar12 + 8);
  if ((lVar11 == 0) || (*(long *)(*plVar12 + 0x28) == 0)) goto LAB_01073060;
  uVar8 = vtabCallConstructor(param_1,lVar7,plVar12,lVar11,param_4);
  if ((int)uVar8 != 0) {
    return uVar8;
  }
  plVar18 = (long *)(lVar7 + 0x50);
  plVar12 = (long *)*plVar18;
  if (plVar12 == (long *)0x0) {
    return 0;
  }
  while (*plVar12 != param_1) {
    plVar12 = (long *)plVar12[5];
    if (plVar12 == (long *)0x0) {
      return 0;
    }
  }
  lVar7 = (long)*(int *)(param_1 + 0x214);
  if (0x33333332 < *(int *)(param_1 + 0x214) * -0x33333333 + 0x19999999U) goto LAB_010731b8;
  uVar9 = *(ulong *)(param_1 + 0x238);
  uVar15 = lVar7 * 8 + 0x28;
  if (uVar9 == 0) {
    uVar9 = sqlite3DbMallocRawNN(param_1,uVar15);
LAB_01073198:
    if (uVar9 == 0) {
      return 7;
    }
    lVar7 = (long)*(int *)(param_1 + 0x214);
  }
  else {
    if (*(ulong *)(param_1 + 0x1e8) <= uVar9) {
LAB_01073190:
      uVar9 = dbReallocFinish(param_1);
      goto LAB_01073198;
    }
    if (uVar9 < *(ulong *)(param_1 + 0x1d8)) {
      if ((uVar9 < *(ulong *)(param_1 + 0x1e0)) || (*(ushort *)(param_1 + 0x19e) < uVar15))
      goto LAB_01073190;
    }
    else if (0x80 < uVar15) goto LAB_01073190;
  }
  puVar2 = (undefined8 *)(uVar9 + lVar7 * 8);
  puVar2[4] = 0;
  puVar2[1] = 0;
  *puVar2 = 0;
  puVar2[3] = 0;
  puVar2[2] = 0;
  *(ulong *)(param_1 + 0x238) = uVar9;
LAB_010731b8:
  do {
    plVar12 = (long *)*plVar18;
    plVar18 = plVar12 + 5;
  } while (*plVar12 != param_1);
  iVar5 = *(int *)(param_1 + 0x214);
  lVar7 = plVar12[3];
  *(long **)(*(long *)(param_1 + 0x238) + (long)iVar5 * 8) = plVar12;
  *(int *)(param_1 + 0x214) = iVar5 + 1;
  *(int *)(plVar12 + 3) = (int)lVar7 + 1;
  return 0;
LAB_010730fc:
  if (uVar14 == 0) goto code_r0x01073100;
  goto LAB_010730b8;
code_r0x01073100:
  puVar13 = findElementWithHash_nullElement;
  goto LAB_01073008;
}

