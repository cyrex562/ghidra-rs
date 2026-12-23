
void releaseMemArray(ulong param_1,int param_2)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  long lVar4;
  ulong uVar5;
  
  if ((param_1 != 0) && (param_2 != 0)) {
    lVar4 = *(long *)(param_1 + 0x28);
    uVar5 = param_1 + (long)param_2 * 0x38;
    if (*(long *)(lVar4 + 0x2f8) == 0) {
      do {
        if ((*(ushort *)(param_1 + 8) & 0x2400) == 0) {
          if (*(int *)(param_1 + 0x20) != 0) {
            puVar2 = *(undefined8 **)(param_1 + 0x18);
            if (*(long *)(lVar4 + 0x2f8) == 0) {
              if (puVar2 < *(undefined8 **)(lVar4 + 0x1e8)) {
                if (puVar2 < *(undefined8 **)(lVar4 + 0x1d8)) {
                  if (puVar2 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_0105e878;
                  uVar3 = *(undefined8 *)(lVar4 + 0x1c0);
                  *(undefined8 **)(lVar4 + 0x1c0) = puVar2;
                  *puVar2 = uVar3;
                }
                else {
                  uVar3 = *(undefined8 *)(lVar4 + 0x1d0);
                  *(undefined8 **)(lVar4 + 0x1d0) = puVar2;
                  *puVar2 = uVar3;
                }
              }
              else {
LAB_0105e878:
                if (puVar2 != (undefined8 *)0x0) {
                  if (sqlite3Config != 0) {
                    iVar1 = (*DAT_01118580)(puVar2);
                    sqlite3Stat = sqlite3Stat - iVar1;
                    DAT_0111a540 = DAT_0111a540 + -1;
                  }
                  (*DAT_01118570)(puVar2);
                }
              }
            }
            else {
              measureAllocationSize(lVar4);
            }
            *(undefined4 *)(param_1 + 0x20) = 0;
          }
        }
        else {
          vdbeMemClear(param_1);
        }
        *(undefined2 *)(param_1 + 8) = 0x80;
        param_1 = param_1 + 0x38;
      } while (param_1 < uVar5);
    }
    else {
      do {
        if ((*(int *)(param_1 + 0x20) != 0) &&
           (puVar2 = *(undefined8 **)(param_1 + 0x18), puVar2 != (undefined8 *)0x0)) {
          if (*(long *)(lVar4 + 0x2f8) == 0) {
            if (puVar2 < *(undefined8 **)(lVar4 + 0x1e8)) {
              if (puVar2 < *(undefined8 **)(lVar4 + 0x1d8)) {
                if (puVar2 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_0105e788;
                uVar3 = *(undefined8 *)(lVar4 + 0x1c0);
                *(undefined8 **)(lVar4 + 0x1c0) = puVar2;
                *puVar2 = uVar3;
              }
              else {
                uVar3 = *(undefined8 *)(lVar4 + 0x1d0);
                *(undefined8 **)(lVar4 + 0x1d0) = puVar2;
                *puVar2 = uVar3;
              }
            }
            else {
LAB_0105e788:
              if (sqlite3Config != 0) {
                iVar1 = (*DAT_01118580)(puVar2);
                sqlite3Stat = sqlite3Stat - iVar1;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar2);
            }
          }
          else {
            measureAllocationSize(lVar4);
          }
        }
        param_1 = param_1 + 0x38;
      } while (param_1 < uVar5);
    }
  }
  return;
}

