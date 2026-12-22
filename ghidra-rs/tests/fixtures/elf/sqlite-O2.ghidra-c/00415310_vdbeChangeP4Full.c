
void vdbeChangeP4Full(undefined8 *param_1,long param_2,char *param_3,int param_4)

{
  size_t sVar1;
  undefined8 uVar2;
  ulong uVar3;
  
  if (*(char *)(param_2 + 1) != '\0') {
    freeP4(*param_1,(int)*(char *)(param_2 + 1),*(undefined8 *)(param_2 + 0x10));
    *(undefined1 *)(param_2 + 1) = 0;
    *(undefined8 *)(param_2 + 0x10) = 0;
  }
  if (param_4 < 0) {
    sqlite3VdbeChangeP4(param_1,(int)(param_2 - param_1[0x12] >> 3) * -0x55555555,param_3);
    return;
  }
  uVar3 = (ulong)param_4;
  if (param_4 == 0) {
    if (param_3 == (char *)0x0) {
      uVar3 = 0;
    }
    else {
      sVar1 = strlen(param_3);
      uVar3 = (ulong)((uint)sVar1 & 0x3fffffff);
    }
  }
  uVar2 = sqlite3DbStrNDup(*param_1,param_3,uVar3);
  *(undefined1 *)(param_2 + 1) = 0xf9;
  *(undefined8 *)(param_2 + 0x10) = uVar2;
  return;
}

