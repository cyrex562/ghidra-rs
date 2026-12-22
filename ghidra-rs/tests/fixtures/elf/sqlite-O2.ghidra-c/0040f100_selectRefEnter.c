
undefined8 selectRefEnter(long param_1,long param_2)

{
  int iVar1;
  int *piVar2;
  undefined8 *puVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  undefined8 uVar7;
  int *piVar8;
  
  piVar2 = *(int **)(param_2 + 0x28);
  if (*piVar2 == 0) {
    return 0;
  }
  puVar3 = *(undefined8 **)(param_1 + 0x28);
  lVar4 = puVar3[2];
  lVar5 = *piVar2 + lVar4;
  puVar3[2] = lVar5;
  lVar5 = sqlite3DbRealloc(*puVar3,puVar3[3],lVar5 * 4);
  if (lVar5 == 0) {
    puVar3[2] = 0;
    uVar7 = 2;
  }
  else {
    iVar1 = *piVar2;
    puVar3[3] = lVar5;
    if (0 < iVar1) {
      piVar8 = piVar2 + 0x12;
      lVar6 = 0;
      do {
        iVar1 = *piVar8;
        piVar8 = piVar8 + 0x1c;
        *(int *)(lVar5 + lVar4 * 4 + lVar6 * 4) = iVar1;
        lVar6 = lVar6 + 1;
      } while (lVar6 < *piVar2);
    }
    uVar7 = 0;
  }
  return uVar7;
}

