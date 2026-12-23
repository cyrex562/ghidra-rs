
void FUN_140055960(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  int iVar3;
  
  if (param_2 != (undefined8 *)0x0) {
    do {
      puVar1 = (undefined8 *)param_2[10];
      if ((char *)param_2[5] != (char *)0x0) {
        FUN_14004fd70(param_1,(char *)param_2[5]);
      }
      if ((int *)param_2[6] != (int *)0x0) {
        FUN_140055d40(param_1,(int *)param_2[6]);
      }
      if ((undefined8 *)param_2[2] != (undefined8 *)0x0) {
        FUN_140050200(param_1,(undefined8 *)param_2[2],1);
      }
      FUN_1400509d0(param_1,(ulonglong *)param_2[7]);
      if ((undefined8 *)param_2[8] != (undefined8 *)0x0) {
        FUN_140055b60(param_1,(undefined8 *)param_2[8]);
      }
      FUN_1400504b0(param_1,(int *)param_2[4]);
      puVar2 = (undefined8 *)param_2[9];
      if (puVar2 == (undefined8 *)0x0) {
LAB_140055989:
        if (param_1 != 0) goto LAB_140055992;
LAB_140055a80:
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(param_2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(param_2);
      }
      else {
        if (param_1 == 0) {
LAB_140055ad0:
          if (DAT_14011ca28 != 0) {
            iVar3 = (*DAT_14011ca60)(puVar2);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar2);
          goto LAB_140055989;
        }
        if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_140055ad0;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055ad0;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar2);
        }
LAB_140055992:
        if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= param_2) goto LAB_140055a80;
          if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055a80;
            *param_2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = param_2;
          }
          else {
            *param_2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = param_2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)param_2);
        }
      }
      param_2 = puVar1;
    } while (puVar1 != (undefined8 *)0x0);
  }
  return;
}

