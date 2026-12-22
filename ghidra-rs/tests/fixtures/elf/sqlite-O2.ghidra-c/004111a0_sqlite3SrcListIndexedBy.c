
void sqlite3SrcListIndexedBy(undefined8 *param_1,int *param_2,long *param_3)

{
  int iVar1;
  byte *pbVar2;
  undefined8 uVar3;
  
  if (param_2 != (int *)0x0) {
    if ((int)param_3[1] != 0) {
      iVar1 = *param_2 + -1;
      if (((int)param_3[1] == 1) && (*param_3 == 0)) {
        pbVar2 = (byte *)((long)param_2 + (long)iVar1 * 0x70 + 0x45);
        *pbVar2 = *pbVar2 | 1;
      }
      else {
        uVar3 = sqlite3DbStrNDup(*param_1,*param_3);
        sqlite3Dequote();
        pbVar2 = (byte *)((long)param_2 + (long)iVar1 * 0x70 + 0x45);
        *pbVar2 = *pbVar2 | 2;
        *(undefined8 *)(param_2 + (long)iVar1 * 0x1c + 0x1a) = uVar3;
      }
      return;
    }
  }
  return;
}

