
undefined8 FUN_1400810a0(longlong param_1,longlong *param_2,longlong param_3)

{
  byte *pbVar1;
  int *piVar2;
  code *UNRECOVERED_JUMPTABLE;
  uint uVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  byte *pbVar6;
  char cVar7;
  byte bVar8;
  uint *puVar9;
  char cVar10;
  longlong lVar11;
  longlong lVar12;
  uint *puVar13;
  
  if (*(char *)((longlong)param_2 + 0x3f) != '\x01') {
    return 0;
  }
  lVar11 = *param_2;
  if (lVar11 == 0) {
    if (param_3 != 0) {
      return 0;
    }
    uVar4 = 0;
  }
  else {
    uVar3 = FUN_1400d1d60(lVar11);
    uVar3 = uVar3 & 0x3fffffff;
    uVar4 = (ulonglong)uVar3;
    if (param_3 != 0) {
      if (uVar3 == 0) {
        uVar4 = 0;
      }
      else {
        uVar3 = uVar3 + 1;
        lVar12 = 0;
        do {
          if ((ulonglong)*(byte *)(param_3 + lVar12) == 0) {
            cVar7 = (&DAT_1400fd2b0)[*(byte *)(lVar11 + lVar12)];
            cVar10 = '\0';
LAB_140081162:
            if (cVar10 != cVar7) {
              return 0;
            }
            break;
          }
          cVar10 = (&DAT_1400fd2b0)[*(byte *)(param_3 + lVar12)];
          cVar7 = (&DAT_1400fd2b0)[*(byte *)(lVar11 + lVar12)];
          if (cVar10 != cVar7) goto LAB_140081162;
          uVar3 = uVar3 - 1;
          lVar12 = lVar12 + 1;
        } while (1 < uVar3);
      }
      goto LAB_140081171;
    }
  }
  if (lVar11 != 0) {
    return 0;
  }
LAB_140081171:
  if (*(char *)(param_3 + uVar4) == '_') {
    puVar13 = (uint *)(param_1 + 0x220);
    pbVar1 = *(byte **)param_2[9];
    if (*(longlong *)(param_1 + 0x230) == 0) {
      puVar9 = (uint *)(param_1 + 0x224);
    }
    else {
      bVar8 = *pbVar1;
      if (bVar8 == 0) {
        uVar3 = 0;
      }
      else {
        uVar3 = 0;
        pbVar6 = pbVar1;
        do {
          pbVar6 = pbVar6 + 1;
          uVar3 = ((byte)(&DAT_1400fd2b0)[bVar8] + uVar3) * -0x61c8864f;
          bVar8 = *pbVar6;
        } while (bVar8 != 0);
      }
      puVar9 = (uint *)(*(longlong *)(param_1 + 0x230) +
                       ((ulonglong)uVar3 % (ulonglong)*puVar13) * 0x10);
      puVar13 = puVar9;
    }
    uVar3 = *puVar9;
    puVar9 = (uint *)&DAT_14011eb38;
    if (uVar3 != 0) {
      puVar13 = puVar13 + 2;
LAB_140081201:
      puVar13 = *(uint **)puVar13;
      uVar3 = uVar3 - 1;
      lVar11 = 0;
      do {
        bVar8 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar11);
        if (bVar8 == pbVar1[lVar11]) {
          if ((ulonglong)bVar8 == 0) {
            puVar9 = puVar13;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar8] != (&DAT_1400fd2b0)[pbVar1[lVar11]]) goto LAB_140081233;
        lVar11 = lVar11 + 1;
      } while( true );
    }
LAB_14008123c:
    if (((*(undefined8 **)(puVar9 + 4) != (undefined8 *)0x0) &&
        (piVar2 = (int *)**(undefined8 **)(puVar9 + 4), 2 < *piVar2)) &&
       (UNRECOVERED_JUMPTABLE = *(code **)(piVar2 + 0x2e), UNRECOVERED_JUMPTABLE != (code *)0x0)) {
                    /* WARNING: Could not recover jumptable at 0x00014008126d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar5 = (*UNRECOVERED_JUMPTABLE)(param_3 + uVar4 + 1);
      return uVar5;
    }
  }
  return 0;
LAB_140081233:
  if (uVar3 == 0) goto LAB_14008123c;
  goto LAB_140081201;
}

