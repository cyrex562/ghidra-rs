
undefined8 sqlite3IsShadowTableOf(long param_1,undefined8 *param_2,byte *param_3)

{
  uint *puVar1;
  uint uVar2;
  byte bVar3;
  char cVar4;
  uint uVar5;
  usize uVar6;
  undefined8 uVar7;
  code *UNRECOVERED_JUMPTABLE;
  uint uVar8;
  byte *pbVar9;
  int *piVar10;
  uint uVar11;
  undefined1 *puVar12;
  char cVar13;
  ulong uVar14;
  byte *pbVar15;
  byte *pbVar16;
  c_char *s;
  
  if (*(char *)((long)param_2 + 0x3f) != '\x01') {
    return 0;
  }
  s = (c_char *)*param_2;
  if (s == (c_char *)0x0) {
    if (param_3 != (byte *)0x0) {
      return 0;
    }
    uVar8 = 0;
LAB_010ab064:
    if (s != (c_char *)0x0) {
      return 0;
    }
  }
  else {
    uVar6 = strlen(s);
    uVar8 = (uint)uVar6 & 0x3fffffff;
    if (param_3 == (byte *)0x0) goto LAB_010ab064;
    if ((uVar6 & 0x3fffffff) != 0) {
      uVar11 = uVar8 + 1;
      pbVar9 = param_3;
      do {
        if ((ulong)*pbVar9 == 0) {
          cVar13 = '\0';
          cVar4 = sqlite3UpperToLower[*s];
LAB_010ab080:
          if (cVar13 != cVar4) {
            return 0;
          }
          break;
        }
        cVar13 = sqlite3UpperToLower[*pbVar9];
        cVar4 = sqlite3UpperToLower[*s];
        if (cVar13 != cVar4) goto LAB_010ab080;
        uVar11 = uVar11 - 1;
        pbVar9 = pbVar9 + 1;
        s = s + 1;
      } while (1 < uVar11);
    }
  }
  if (param_3[uVar8] != 0x5f) {
    return 0;
  }
  puVar1 = (uint *)(param_1 + 0x218);
  pbVar9 = *(byte **)param_2[9];
  if (*(long *)(param_1 + 0x228) == 0) {
    uVar11 = *(uint *)(param_1 + 0x21c);
  }
  else {
    bVar3 = *pbVar9;
    if (bVar3 == 0) {
      uVar11 = 0;
    }
    else {
      uVar11 = 0;
      pbVar15 = pbVar9;
      do {
        pbVar15 = pbVar15 + 1;
        uVar14 = (ulong)bVar3;
        bVar3 = *pbVar15;
        uVar11 = (uVar11 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
      } while (bVar3 != 0);
    }
    uVar2 = *puVar1;
    uVar5 = 0;
    if (uVar2 != 0) {
      uVar5 = uVar11 / uVar2;
    }
    puVar1 = (uint *)(*(long *)(param_1 + 0x228) + (ulong)(uVar11 - uVar5 * uVar2) * 0x10);
    uVar11 = *puVar1;
  }
  if (uVar11 != 0) {
    puVar12 = (undefined1 *)(puVar1 + 2);
LAB_010ab174:
    puVar12 = *(undefined1 **)puVar12;
    uVar11 = uVar11 - 1;
    pbVar15 = *(byte **)((long)puVar12 + 0x18);
    pbVar16 = pbVar9;
    do {
      bVar3 = *pbVar15;
      if (bVar3 == *pbVar16) {
        if (bVar3 == 0) goto LAB_010ab0f8;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar16]) goto LAB_010ab1b8;
      pbVar15 = pbVar15 + 1;
      pbVar16 = pbVar16 + 1;
    } while( true );
  }
  puVar12 = findElementWithHash_nullElement;
LAB_010ab0f8:
  if (((*(undefined8 **)((long)puVar12 + 0x10) == (undefined8 *)0x0) ||
      (piVar10 = (int *)**(undefined8 **)((long)puVar12 + 0x10), *piVar10 < 3)) ||
     (UNRECOVERED_JUMPTABLE = *(code **)(piVar10 + 0x2e), UNRECOVERED_JUMPTABLE == (code *)0x0)) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x010ab128. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar7 = (*UNRECOVERED_JUMPTABLE)(param_3 + uVar8 + 1);
  return uVar7;
LAB_010ab1b8:
  if (uVar11 == 0) goto code_r0x010ab1bc;
  goto LAB_010ab174;
code_r0x010ab1bc:
  puVar12 = findElementWithHash_nullElement;
  goto LAB_010ab0f8;
}

