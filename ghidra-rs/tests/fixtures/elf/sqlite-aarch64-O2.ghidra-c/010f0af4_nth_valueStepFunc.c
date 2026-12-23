
void nth_valueStepFunc(long *param_1,undefined8 param_2,long *param_3)

{
  ushort uVar1;
  int iVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  double *pdVar6;
  undefined8 *puVar7;
  long lVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  double dVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    plVar3 = (long *)createAggContext(param_1,0x10);
  }
  else {
    plVar3 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar3 == (long *)0x0) {
    return;
  }
  iVar2 = sqlite3_value_numeric_type(param_3[1]);
  if (iVar2 == 2) {
    pdVar6 = (double *)param_3[1];
    uVar1 = *(ushort *)(pdVar6 + 1);
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar11 = 0.0;
        }
        else {
          dVar11 = (double)memRealValue();
        }
      }
      else {
        dVar11 = (double)(long)*pdVar6;
      }
    }
    else {
      dVar11 = *pdVar6;
    }
    lVar5 = (long)dVar11;
    if (dVar11 != (double)lVar5) goto LAB_010f0c20;
  }
  else {
    if (iVar2 != 1) goto LAB_010f0c20;
    plVar4 = (long *)param_3[1];
    uVar1 = *(ushort *)(plVar4 + 1);
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 >> 3 & 1) == 0) {
        if (((uVar1 & 0x12) == 0) || (plVar4[2] == 0)) goto LAB_010f0c20;
        lVar5 = memIntValue();
      }
      else {
        lVar5 = doubleToInt64(*plVar4);
      }
    }
    else {
      lVar5 = *plVar4;
    }
  }
  if (lVar5 < 1) {
LAB_010f0c20:
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    sqlite3VdbeMemSetStr
              (*param_1,"second argument to nth_value must be a positive integer",0xffffffffffffffff
               ,1,0xffffffffffffffff);
    return;
  }
  lVar8 = *plVar3;
  *plVar3 = lVar8 + 1;
  if (lVar5 != lVar8 + 1) {
    return;
  }
  puVar10 = (undefined8 *)*param_3;
  if (((puVar10 == (undefined8 *)0x0) || (iVar2 = sqlite3_initialize(), iVar2 != 0)) ||
     (puVar7 = (undefined8 *)sqlite3Malloc(0x38), puVar7 == (undefined8 *)0x0)) {
LAB_010f0bfc:
    lVar5 = *param_1;
    plVar3[1] = 0;
    if ((*(ushort *)(lVar5 + 8) & 0x2400) == 0) {
      *(undefined2 *)(lVar5 + 8) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull();
      lVar5 = *param_1;
    }
    lVar5 = *(long *)(lVar5 + 0x28);
    *(undefined4 *)((long)param_1 + 0x24) = 7;
    if ((*(char *)(lVar5 + 99) == '\0') && (*(char *)(lVar5 + 100) == '\0')) {
      *(undefined1 *)(lVar5 + 99) = 1;
      if (0 < *(int *)(lVar5 + 0xdc)) {
        *(undefined4 *)(lVar5 + 400) = 1;
      }
      *(undefined2 *)(lVar5 + 0x19c) = 0;
      *(int *)(lVar5 + 0x198) = *(int *)(lVar5 + 0x198) + 1;
      if (*(long *)(lVar5 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar5 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    puVar7[6] = 0;
    puVar7[3] = 0;
    puVar7[2] = 0;
    puVar7[5] = 0;
    puVar7[4] = 0;
    puVar7[1] = 0;
    *puVar7 = 0;
    uVar13 = puVar10[1];
    uVar12 = *puVar10;
    uVar9 = puVar10[2];
    puVar7[5] = 0;
    puVar7[1] = uVar13;
    *puVar7 = uVar12;
    uVar1 = *(ushort *)(puVar7 + 1);
    puVar7[2] = uVar9;
    *(ushort *)(puVar7 + 1) = uVar1 & 0xfbff;
    if ((uVar1 & 0x12) != 0) {
      *(ushort *)(puVar7 + 1) = uVar1 & 0xe3ff | 0x1000;
      iVar2 = sqlite3VdbeMemMakeWriteable();
      if (iVar2 != 0) {
        sqlite3ValueFree();
        goto LAB_010f0bfc;
      }
    }
    plVar3[1] = (long)puVar7;
  }
  return;
}

