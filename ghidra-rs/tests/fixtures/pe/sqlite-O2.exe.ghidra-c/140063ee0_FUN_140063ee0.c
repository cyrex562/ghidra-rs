
void FUN_140063ee0(longlong *param_1,int *param_2)

{
  undefined8 *puVar1;
  char cVar2;
  longlong lVar3;
  longlong lVar4;
  undefined8 *puVar5;
  longlong *plVar6;
  
  lVar3 = *param_1;
  if (param_1[0x29] != 0) {
    FUN_1400117e0(param_1);
  }
  *(undefined1 *)((longlong)param_1 + 0xc5) = 1;
  if (lVar3 == 0) {
    puVar5 = (undefined8 *)FUN_140002c10(200);
  }
  else {
    if (199 < *(ushort *)(lVar3 + 0x1a4)) {
      puVar5 = *(undefined8 **)(lVar3 + 0x1c8);
      if (puVar5 == (undefined8 *)0x0) {
        puVar5 = *(undefined8 **)(lVar3 + 0x1c0);
        if (puVar5 == (undefined8 *)0x0) {
          *(int *)(lVar3 + 0x1b8) = *(int *)(lVar3 + 0x1b8) + 1;
          goto LAB_140063f90;
        }
        *(undefined8 *)(lVar3 + 0x1c0) = *puVar5;
      }
      else {
        *(undefined8 *)(lVar3 + 0x1c8) = *puVar5;
      }
      *(int *)(lVar3 + 0x1b0) = *(int *)(lVar3 + 0x1b0) + 1;
      goto LAB_140063fa9;
    }
    if (*(int *)(lVar3 + 0x1a0) == 0) {
      *(int *)(lVar3 + 0x1b4) = *(int *)(lVar3 + 0x1b4) + 1;
    }
    else if (*(char *)(lVar3 + 99) != '\0') goto LAB_14006404b;
LAB_140063f90:
    puVar5 = (undefined8 *)FUN_14001d200(lVar3,200);
  }
  if (puVar5 == (undefined8 *)0x0) {
LAB_14006404b:
    if (param_2 == (int *)0x0) {
      return;
    }
    FUN_140055d40(lVar3,param_2);
    return;
  }
LAB_140063fa9:
  puVar5[0x16] = 0;
  puVar5[0x17] = 0;
  puVar5[0x14] = 0;
  puVar5[0x15] = 0;
  puVar5[0x12] = 0;
  puVar5[0x13] = 0;
  puVar5[0x10] = 0;
  puVar5[0x11] = 0;
  puVar5[0xe] = 0;
  puVar5[0xf] = 0;
  puVar5[0xc] = 0;
  puVar5[0xd] = 0;
  puVar5[10] = 0;
  puVar5[0xb] = 0;
  puVar5[8] = 0;
  puVar5[9] = 0;
  puVar5[6] = 0;
  puVar5[7] = 0;
  puVar5[4] = 0;
  puVar5[5] = 0;
  puVar5[2] = 0;
  puVar5[3] = 0;
  puVar5[0x18] = 0;
  param_1[0x16] = (longlong)puVar5;
  *puVar5 = param_1;
  puVar5[1] = param_2;
  if (*param_1 == 0) {
    plVar6 = (longlong *)FUN_140002c10(0x18);
  }
  else {
    plVar6 = FUN_14001cfd0(*param_1,0x18);
  }
  if (plVar6 == (longlong *)0x0) {
    FUN_1400b8530(*param_1,puVar5);
    cVar2 = *(char *)(lVar3 + 99);
  }
  else {
    *plVar6 = param_1[0x30];
    param_1[0x30] = (longlong)plVar6;
    plVar6[1] = (longlong)puVar5;
    plVar6[2] = (longlong)FUN_1400b8530;
    cVar2 = *(char *)(lVar3 + 99);
  }
  if (cVar2 == '\0') {
    puVar1 = puVar5 + 2;
    puVar5[2] = "sqlite_returning";
    *(undefined2 *)(puVar5 + 4) = 0x295;
    *(undefined1 *)((longlong)puVar5 + 0x22) = 1;
    lVar4 = *(longlong *)(*(longlong *)(lVar3 + 0x20) + 0x38);
    puVar5[7] = lVar4;
    puVar5[8] = lVar4;
    puVar5[9] = puVar5 + 0xb;
    *(undefined1 *)(puVar5 + 0xb) = 0x95;
    puVar5[0xc] = puVar1;
    puVar5[0x11] = param_2;
    puVar5 = (undefined8 *)
             FUN_14004e370((uint *)(lVar4 + 0x38),(byte *)"sqlite_returning",(longlong)puVar1);
    if (((puVar5 == puVar1) && (*(char *)(lVar3 + 99) == '\0')) && (*(char *)(lVar3 + 100) == '\0'))
    {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xe4)) {
        *(undefined4 *)(lVar3 + 0x198) = 1;
      }
      *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
      *(undefined2 *)(lVar3 + 0x1a4) = 0;
      if (*(longlong *)(lVar3 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
      }
    }
  }
  return;
}

