
void FUN_140055b60(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  int iVar3;
  
  do {
    puVar1 = (undefined8 *)param_2[4];
    if ((int *)*param_2 != (int *)0x0) {
      FUN_140055d40(param_1,(int *)*param_2);
    }
    if ((char *)param_2[1] != (char *)0x0) {
      FUN_14004fd70(param_1,(char *)param_2[1]);
    }
    if ((int *)param_2[2] != (int *)0x0) {
      FUN_140055d40(param_1,(int *)param_2[2]);
    }
    if ((char *)param_2[3] != (char *)0x0) {
      FUN_14004fd70(param_1,(char *)param_2[3]);
    }
    puVar2 = (undefined8 *)param_2[6];
    if (puVar2 == (undefined8 *)0x0) {
LAB_140055b89:
      if (param_1 != 0) goto LAB_140055b92;
LAB_140055c60:
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(param_2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(param_2);
    }
    else {
      if (param_1 == 0) {
LAB_140055cb0:
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(puVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar2);
        goto LAB_140055b89;
      }
      if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_140055cb0;
        if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055cb0;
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
LAB_140055b92:
      if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= param_2) goto LAB_140055c60;
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140055c60;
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
    if (puVar1 == (undefined8 *)0x0) {
      return;
    }
  } while( true );
}

