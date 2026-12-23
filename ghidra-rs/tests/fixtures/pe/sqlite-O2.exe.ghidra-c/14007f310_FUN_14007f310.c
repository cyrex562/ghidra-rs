
int * FUN_14007f310(longlong param_1,int *param_2,int param_3)

{
  int iVar1;
  int *piVar2;
  uint uVar3;
  int *piVar4;
  char *pcVar5;
  longlong *plVar6;
  longlong lVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  longlong lVar11;
  longlong lVar12;
  ulonglong uVar13;
  
  if (param_2 != (int *)0x0) {
    uVar3 = 0x78;
    if (0 < *param_2) {
      uVar3 = *param_2 * 0x70 | 8;
    }
    piVar4 = (int *)FUN_14001cfd0(param_1,(longlong)(int)uVar3);
    if (piVar4 != (int *)0x0) {
      iVar1 = *param_2;
      piVar4[1] = iVar1;
      *piVar4 = iVar1;
      if (iVar1 < 1) {
        return piVar4;
      }
      lVar12 = 0x70;
      lVar11 = 0;
      do {
        *(undefined8 *)((longlong)piVar4 + lVar12 + -0x68) =
             *(undefined8 *)((longlong)param_2 + lVar12 + -0x68);
        puVar9 = *(undefined8 **)((longlong)param_2 + lVar12 + -0x60);
        if (puVar9 == (undefined8 *)0x0) {
LAB_14007f430:
          puVar8 = (undefined8 *)0x0;
        }
        else {
          lVar7 = FUN_1400d1d60((longlong)puVar9);
          uVar13 = lVar7 + 1;
          if (param_1 == 0) {
            puVar8 = (undefined8 *)FUN_140002c10(uVar13);
          }
          else {
            puVar8 = FUN_14001cfd0(param_1,uVar13);
          }
          if (puVar8 == (undefined8 *)0x0) goto LAB_14007f430;
          FUN_1400d2d90(puVar8,puVar9,uVar13);
        }
        *(undefined8 **)((longlong)piVar4 + lVar12 + -0x60) = puVar8;
        puVar9 = *(undefined8 **)((longlong)param_2 + lVar12 + -0x58);
        if (puVar9 == (undefined8 *)0x0) {
LAB_14007f490:
          puVar8 = (undefined8 *)0x0;
        }
        else {
          lVar7 = FUN_1400d1d60((longlong)puVar9);
          uVar13 = lVar7 + 1;
          if (param_1 == 0) {
            puVar8 = (undefined8 *)FUN_140002c10(uVar13);
          }
          else {
            puVar8 = FUN_14001cfd0(param_1,uVar13);
          }
          if (puVar8 == (undefined8 *)0x0) goto LAB_14007f490;
          FUN_1400d2d90(puVar8,puVar9,uVar13);
        }
        *(undefined8 **)((longlong)piVar4 + lVar12 + -0x58) = puVar8;
        puVar9 = *(undefined8 **)((longlong)param_2 + lVar12 + -0x50);
        if (puVar9 == (undefined8 *)0x0) {
LAB_14007f4f0:
          puVar8 = (undefined8 *)0x0;
        }
        else {
          lVar7 = FUN_1400d1d60((longlong)puVar9);
          uVar13 = lVar7 + 1;
          if (param_1 == 0) {
            puVar8 = (undefined8 *)FUN_140002c10(uVar13);
          }
          else {
            puVar8 = FUN_14001cfd0(param_1,uVar13);
          }
          if (puVar8 == (undefined8 *)0x0) goto LAB_14007f4f0;
          FUN_1400d2d90(puVar8,puVar9,uVar13);
        }
        *(undefined8 **)((longlong)piVar4 + lVar12 + -0x50) = puVar8;
        uVar13 = *(ulonglong *)((longlong)param_2 + lVar12 + -0x2c);
        *(ulonglong *)((longlong)piVar4 + lVar12 + -0x2c) = uVar13;
        *(undefined4 *)((longlong)piVar4 + lVar12 + -0x24) =
             *(undefined4 *)((longlong)param_2 + lVar12 + -0x24);
        *(undefined8 *)((longlong)piVar4 + lVar12 + -0x38) =
             *(undefined8 *)((longlong)param_2 + lVar12 + -0x38);
        uVar13 = uVar13 >> 0x20;
        if ((uVar13 & 2) != 0) {
          puVar9 = *(undefined8 **)((longlong)param_2 + lVar12 + -8);
          if (puVar9 == (undefined8 *)0x0) {
LAB_14007f570:
            puVar8 = (undefined8 *)0x0;
          }
          else {
            lVar7 = FUN_1400d1d60((longlong)puVar9);
            uVar13 = lVar7 + 1;
            if (param_1 == 0) {
              puVar8 = (undefined8 *)FUN_140002c10(uVar13);
            }
            else {
              puVar8 = FUN_14001cfd0(param_1,uVar13);
            }
            if (puVar8 == (undefined8 *)0x0) goto LAB_14007f570;
            FUN_1400d2d90(puVar8,puVar9,uVar13);
          }
          *(undefined8 **)((longlong)piVar4 + lVar12 + -8) = puVar8;
          uVar13 = (ulonglong)*(uint *)((longlong)piVar4 + lVar12 + -0x28);
        }
        piVar2 = *(int **)((longlong)param_2 + lVar12);
        *(int **)((longlong)piVar4 + lVar12) = piVar2;
        if ((char)uVar13 < '\0') {
          *piVar2 = *piVar2 + 1;
          uVar13 = (ulonglong)*(uint *)((longlong)piVar4 + lVar12 + -0x28);
        }
        if ((uVar13 & 4) != 0) {
          puVar9 = FUN_14007f0d0(param_1,*(int **)((longlong)param_2 + lVar12 + -8),param_3);
          *(undefined8 **)((longlong)piVar4 + lVar12 + -8) = puVar9;
        }
        lVar7 = *(longlong *)((longlong)param_2 + lVar12 + -0x48);
        *(longlong *)((longlong)piVar4 + lVar12 + -0x48) = lVar7;
        if (lVar7 != 0) {
          *(int *)(lVar7 + 0x2c) = *(int *)(lVar7 + 0x2c) + 1;
        }
        uVar10 = FUN_14007ee00(param_1,*(undefined1 **)((longlong)param_2 + lVar12 + -0x40),param_3)
        ;
        *(undefined8 *)((longlong)piVar4 + lVar12 + -0x40) = uVar10;
        pcVar5 = *(char **)((longlong)param_2 + lVar12 + -0x20);
        if (pcVar5 == (char *)0x0) {
          pcVar5 = (char *)0x0;
        }
        else {
          pcVar5 = FUN_14007fd20(param_1,pcVar5,param_3,(undefined8 *)0x0);
        }
        *(char **)((longlong)piVar4 + lVar12 + -0x20) = pcVar5;
        plVar6 = FUN_14007f740(param_1,*(longlong **)((longlong)param_2 + lVar12 + -0x18));
        *(longlong **)((longlong)piVar4 + lVar12 + -0x18) = plVar6;
        *(undefined8 *)((longlong)piVar4 + lVar12 + -0x10) =
             *(undefined8 *)((longlong)param_2 + lVar12 + -0x10);
        lVar11 = lVar11 + 1;
        lVar12 = lVar12 + 0x70;
        if (*param_2 <= lVar11) {
          return piVar4;
        }
      } while( true );
    }
  }
  return (int *)0x0;
}

