
ulong vdbeMergeEngineInit(long param_1,uint *param_2)

{
  bool bVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  ulong uVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  int iVar10;
  undefined8 uVar11;
  long *plVar12;
  int iVar13;
  int iVar14;
  long lVar15;
  long *plVar16;
  undefined4 local_64;
  
  uVar2 = *param_2;
  *(long *)(param_2 + 2) = param_1;
  if (0 < (int)uVar2) {
    lVar15 = 0;
    do {
      lVar7 = *(long *)(param_2 + 6);
      plVar16 = *(long **)(lVar7 + lVar15 + 0x48);
      if (plVar16 != (long *)0x0) {
        lVar9 = *plVar16;
        uVar11 = *(undefined8 *)(*(long *)(lVar9 + 0x10) + 0x20);
        uVar5 = vdbeMergeEngineInit(lVar9,plVar16[1]);
        if ((int)uVar5 != 0) {
          return uVar5;
        }
        lVar3 = plVar16[3];
        plVar12 = (long *)(lVar9 + 0x58);
        lVar8 = *plVar12;
        lVar6 = *(long *)(lVar9 + 0x60);
        if (lVar8 == 0) {
          uVar5 = vdbeSorterOpenTempFile(uVar11,lVar6,plVar12);
          *(undefined8 *)(lVar9 + 0x60) = 0;
          if ((int)uVar5 != 0) {
            return uVar5;
          }
          lVar8 = *plVar12;
          lVar6 = 0;
        }
        plVar16[7] = lVar8;
        plVar16[2] = lVar6;
        *(long *)(lVar9 + 0x60) = lVar6 + (int)lVar3;
        uVar5 = vdbePmaReaderNext(lVar7 + lVar15);
        if ((int)uVar5 != 0) {
          return uVar5;
        }
      }
      lVar15 = lVar15 + 0x50;
    } while ((ulong)uVar2 * 0x50 != lVar15);
    uVar2 = *param_2;
    if (1 < (int)uVar2) {
      iVar10 = uVar2 * 2 + -1;
      lVar15 = (ulong)uVar2 * 8 + -4;
      uVar5 = (ulong)uVar2;
      do {
        if ((long)((int)*param_2 / 2) < (long)uVar5) {
          iVar14 = iVar10 + ((int)*param_2 / 2) * -2;
          iVar4 = iVar14 + -1;
        }
        else {
          iVar4 = ((int *)(*(long *)(param_2 + 4) + lVar15))[-1];
          iVar14 = *(int *)(*(long *)(param_2 + 4) + lVar15);
        }
        lVar7 = *(long *)(param_2 + 6) + (long)iVar4 * 0x50;
        iVar13 = iVar14;
        if (*(long *)(lVar7 + 0x18) != 0) {
          lVar9 = *(long *)(param_2 + 6) + (long)iVar14 * 0x50;
          iVar13 = iVar4;
          if (*(long *)(lVar9 + 0x18) != 0) {
            local_64 = 0;
            iVar4 = (**(code **)(*(long *)(param_2 + 2) + 0x40))
                              (*(long *)(param_2 + 2),&local_64,*(undefined8 *)(lVar7 + 0x28),
                               *(undefined4 *)(lVar7 + 0x14),*(undefined8 *)(lVar9 + 0x28),
                               *(undefined4 *)(lVar9 + 0x14));
            if (0 < iVar4) {
              iVar13 = iVar14;
            }
          }
        }
        iVar10 = iVar10 + -2;
        lVar15 = lVar15 + -8;
        *(int *)(*(long *)(param_2 + 4) + uVar5 * 4 + -4) = iVar13;
        bVar1 = 2 < uVar5;
        uVar5 = uVar5 - 1;
      } while (bVar1);
    }
  }
  return (ulong)*(byte *)(*(long *)(param_1 + 0x18) + 0x13);
}

