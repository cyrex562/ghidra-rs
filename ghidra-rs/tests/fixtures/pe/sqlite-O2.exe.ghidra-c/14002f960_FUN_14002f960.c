
void FUN_14002f960(longlong *param_1,int param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  longlong *plVar4;
  
  if (param_2 != 0 && param_1 != (longlong *)0x0) {
    plVar4 = param_1 + (longlong)param_2 * 7;
    lVar1 = param_1[5];
    if (*(longlong *)(lVar1 + 0x300) == 0) {
      do {
        if ((*(byte *)((longlong)param_1 + 9) & 0x24) == 0) {
          if ((int)param_1[4] != 0) {
            puVar2 = (undefined8 *)param_1[3];
            if (*(longlong *)(lVar1 + 0x300) == 0) {
              if (puVar2 < *(undefined8 **)(lVar1 + 0x1f0)) {
                if (puVar2 < *(undefined8 **)(lVar1 + 0x1e0)) {
                  if (puVar2 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_14002fa11;
                  *puVar2 = *(undefined8 *)(lVar1 + 0x1c8);
                  *(undefined8 **)(lVar1 + 0x1c8) = puVar2;
                }
                else {
                  *puVar2 = *(undefined8 *)(lVar1 + 0x1d8);
                  *(undefined8 **)(lVar1 + 0x1d8) = puVar2;
                }
              }
              else {
LAB_14002fa11:
                if (puVar2 != (undefined8 *)0x0) {
                  if (DAT_14011ca28 != 0) {
                    iVar3 = (*DAT_14011ca60)(puVar2);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(puVar2);
                }
              }
            }
            else {
              FUN_14001cf80(lVar1,(ulonglong)puVar2);
            }
            *(undefined4 *)(param_1 + 4) = 0;
          }
        }
        else {
          FUN_140032b50(param_1);
        }
        *(undefined2 *)(param_1 + 1) = 0x80;
        param_1 = param_1 + 7;
      } while (param_1 < plVar4);
    }
    else {
      do {
        if (((int)param_1[4] != 0) &&
           (puVar2 = (undefined8 *)param_1[3], puVar2 != (undefined8 *)0x0)) {
          if (*(longlong *)(lVar1 + 0x300) == 0) {
            if (puVar2 < *(undefined8 **)(lVar1 + 0x1f0)) {
              if (puVar2 < *(undefined8 **)(lVar1 + 0x1e0)) {
                if (puVar2 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_14002fac9;
                *puVar2 = *(undefined8 *)(lVar1 + 0x1c8);
                *(undefined8 **)(lVar1 + 0x1c8) = puVar2;
              }
              else {
                *puVar2 = *(undefined8 *)(lVar1 + 0x1d8);
                *(undefined8 **)(lVar1 + 0x1d8) = puVar2;
              }
            }
            else {
LAB_14002fac9:
              if (DAT_14011ca28 != 0) {
                iVar3 = (*DAT_14011ca60)(puVar2);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(puVar2);
            }
          }
          else {
            FUN_14001cf80(lVar1,(ulonglong)puVar2);
          }
        }
        param_1 = param_1 + 7;
      } while (param_1 < plVar4);
    }
  }
  return;
}

