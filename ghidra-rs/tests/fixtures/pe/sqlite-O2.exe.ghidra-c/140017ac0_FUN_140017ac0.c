
undefined8 FUN_140017ac0(longlong *param_1,int param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong *plVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined8 *puVar10;
  
  if (param_1 == (longlong *)0x0) {
    return 0;
  }
  cVar1 = *(char *)((longlong)param_1 + 0x6d);
  if (((cVar1 != 'm') && (cVar1 != 'v')) && (cVar1 != -0x46)) {
    FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                  2.65303007563209e-314,param_4);
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x28f53
                 );
    return 0x15;
  }
  if ((*(byte *)((longlong)param_1 + 0x6a) & 8) != 0) {
    (*(code *)param_1[0x1f])(8,param_1[0x20],param_1,0);
  }
  uVar2 = *(uint *)(param_1 + 5);
  uVar4 = (ulonglong)(int)uVar2;
  if ((longlong)uVar4 < 1) goto LAB_140017c67;
  lVar9 = param_1[4];
  if (uVar2 == 1) {
    uVar8 = 0;
LAB_140017bca:
    puVar10 = *(undefined8 **)(lVar9 + 8 + uVar8 * 0x20);
    if (puVar10 != (undefined8 *)0x0) {
      *(undefined8 *)(puVar10[1] + 8) = *puVar10;
    }
  }
  else {
    plVar7 = (longlong *)(lVar9 + 0x28);
    uVar8 = 0;
    do {
      puVar10 = (undefined8 *)plVar7[-4];
      if (puVar10 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar10[1] + 8) = *puVar10;
      }
      puVar10 = (undefined8 *)*plVar7;
      if (puVar10 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar10[1] + 8) = *puVar10;
      }
      uVar8 = uVar8 + 2;
      plVar7 = plVar7 + 8;
    } while ((uVar2 & 0x7ffffffe) != uVar8);
    if ((uVar4 & 1) != 0) goto LAB_140017bca;
  }
  lVar9 = 0;
  do {
    lVar3 = *(longlong *)(param_1[4] + 0x18 + lVar9 * 0x20);
    if ((lVar3 != 0) && (plVar7 = *(longlong **)(lVar3 + 0x10), plVar7 != (longlong *)0x0)) {
      do {
        lVar3 = plVar7[2];
        if ((*(char *)(lVar3 + 0x3f) == '\x01') &&
           (plVar6 = *(longlong **)(lVar3 + 0x50), plVar6 != (longlong *)0x0)) {
          if ((longlong *)*plVar6 == param_1) {
            plVar5 = (longlong *)(lVar3 + 0x50);
          }
          else {
            do {
              plVar5 = plVar6;
              plVar6 = (longlong *)plVar5[5];
              if (plVar6 == (longlong *)0x0) goto LAB_140017c2f;
            } while ((longlong *)*plVar6 != param_1);
            plVar5 = plVar5 + 5;
          }
          *plVar5 = plVar6[5];
          FUN_140030100(plVar6);
        }
LAB_140017c2f:
        plVar7 = (longlong *)*plVar7;
      } while (plVar7 != (longlong *)0x0);
      uVar4 = (ulonglong)*(uint *)(param_1 + 5);
    }
    lVar9 = lVar9 + 1;
  } while (lVar9 < (int)uVar4);
LAB_140017c67:
  for (puVar10 = (undefined8 *)param_1[0x45]; puVar10 != (undefined8 *)0x0;
      puVar10 = (undefined8 *)*puVar10) {
    while ((lVar9 = *(longlong *)(puVar10[2] + 0x28), lVar9 != 0 &&
           (plVar7 = *(longlong **)(lVar9 + 0x50), plVar7 != (longlong *)0x0))) {
      if ((longlong *)*plVar7 == param_1) {
        plVar6 = (longlong *)(lVar9 + 0x50);
      }
      else {
        do {
          plVar6 = plVar7;
          plVar7 = (longlong *)plVar6[5];
          if (plVar7 == (longlong *)0x0) goto LAB_140017c80;
        } while ((longlong *)*plVar7 != param_1);
        plVar6 = plVar6 + 5;
      }
      *plVar6 = plVar7[5];
      FUN_140030100(plVar7);
      puVar10 = (undefined8 *)*puVar10;
      if (puVar10 == (undefined8 *)0x0) goto LAB_140017cdf;
    }
LAB_140017c80:
  }
LAB_140017cdf:
  plVar7 = (longlong *)param_1[0x49];
  if (plVar7 != (longlong *)0x0) {
    param_1[0x49] = 0;
    for (lVar9 = param_1[1]; lVar9 != 0; lVar9 = *(longlong *)(lVar9 + 0x10)) {
      *(uint *)(lVar9 + 0xd0) = *(uint *)(lVar9 + 0xd0) & 0xfffffffc | 1;
    }
    do {
      plVar6 = (longlong *)plVar7[5];
      FUN_140030100(plVar7);
      plVar7 = plVar6;
    } while (plVar6 != (longlong *)0x0);
  }
  FUN_140032310((longlong)param_1,0x88);
  if (param_2 == 0) {
    if (param_1[1] != 0) {
LAB_140017d57:
      FUN_14000a390(param_1,5,0x1401084a0);
      return 5;
    }
    if (0 < (longlong)(int)param_1[5]) {
      lVar9 = 0;
      do {
        lVar3 = *(longlong *)(param_1[4] + 8 + lVar9);
        if ((lVar3 != 0) && (*(int *)(lVar3 + 0x18) != 0)) goto LAB_140017d57;
        lVar9 = lVar9 + 0x20;
      } while ((longlong)(int)param_1[5] * 0x20 != lVar9);
    }
  }
  *(undefined1 *)((longlong)param_1 + 0x6d) = 0xa7;
  FUN_14000c5e0(param_1);
  return 0;
}

