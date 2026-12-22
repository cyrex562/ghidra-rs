
undefined8 sqlite3_get_table_cb(long *param_1,int param_2,undefined8 *param_3,undefined8 *param_4)

{
  undefined8 *puVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  void *pvVar5;
  size_t sVar6;
  uint uVar7;
  ulong uVar8;
  
  uVar7 = *(uint *)(param_1 + 2);
  if ((*(int *)((long)param_1 + 0x14) == 0) && (param_3 != (undefined8 *)0x0)) {
    iVar3 = param_2 * 2;
    if (uVar7 < (uint)(*(int *)((long)param_1 + 0x1c) + param_2 * 2)) {
LAB_0044ed90:
      uVar7 = iVar3 + uVar7 * 2;
      *(uint *)(param_1 + 2) = uVar7;
      lVar4 = sqlite3Realloc(*param_1,(ulong)uVar7 << 3);
      if (lVar4 == 0) {
LAB_0044ecc6:
        uVar2 = 7;
        goto LAB_0044eccb;
      }
      *param_1 = lVar4;
      if (*(int *)((long)param_1 + 0x14) != 0) goto LAB_0044ecf4;
LAB_0044ed70:
      *(int *)(param_1 + 3) = param_2;
      if (param_2 < 1) {
        if (param_3 == (undefined8 *)0x0) {
          return 0;
        }
        goto LAB_0044edc0;
      }
    }
    else {
      *(int *)(param_1 + 3) = param_2;
      if (param_2 < 1) goto LAB_0044edc0;
    }
    puVar1 = param_4 + param_2;
    do {
      lVar4 = sqlite3_mprintf(&DAT_004b7643,*param_4);
      if (lVar4 == 0) goto LAB_0044ecc6;
      uVar7 = *(uint *)((long)param_1 + 0x1c);
      param_4 = param_4 + 1;
      *(uint *)((long)param_1 + 0x1c) = uVar7 + 1;
      *(long *)(*param_1 + (ulong)uVar7 * 8) = lVar4;
    } while (puVar1 != param_4);
    if (param_3 == (undefined8 *)0x0) {
      return 0;
    }
  }
  else {
    iVar3 = param_2;
    if (uVar7 < (uint)(*(int *)((long)param_1 + 0x1c) + param_2)) goto LAB_0044ed90;
    if (*(int *)((long)param_1 + 0x14) == 0) goto LAB_0044ed70;
LAB_0044ecf4:
    if ((int)param_1[3] != param_2) {
      sqlite3_free(param_1[1]);
      lVar4 = sqlite3_mprintf("sqlite3_get_table() called with two or more incompatible queries");
      param_1[1] = lVar4;
      uVar2 = 1;
LAB_0044eccb:
      *(undefined4 *)(param_1 + 4) = uVar2;
      return 1;
    }
    if (param_3 == (undefined8 *)0x0) {
      return 0;
    }
    if (param_2 < 1) goto LAB_0044edc0;
  }
  puVar1 = param_3 + param_2;
  do {
    pvVar5 = (void *)0x0;
    if ((char *)*param_3 != (char *)0x0) {
      sVar6 = strlen((char *)*param_3);
      iVar3 = sqlite3_initialize();
      if (iVar3 != 0) goto LAB_0044ecc6;
      uVar8 = (ulong)((uint)sVar6 & 0x3fffffff);
      pvVar5 = (void *)sqlite3Malloc(uVar8 + 1);
      if (pvVar5 == (void *)0x0) goto LAB_0044ecc6;
      pvVar5 = memcpy(pvVar5,(void *)*param_3,uVar8 + 1);
    }
    uVar7 = *(uint *)((long)param_1 + 0x1c);
    param_3 = param_3 + 1;
    *(uint *)((long)param_1 + 0x1c) = uVar7 + 1;
    *(void **)(*param_1 + (ulong)uVar7 * 8) = pvVar5;
  } while (param_3 != puVar1);
LAB_0044edc0:
  *(int *)((long)param_1 + 0x14) = *(int *)((long)param_1 + 0x14) + 1;
  return 0;
}

