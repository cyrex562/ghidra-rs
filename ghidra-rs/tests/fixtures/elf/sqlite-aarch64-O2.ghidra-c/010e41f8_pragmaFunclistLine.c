
void pragmaFunclistLine(undefined8 param_1,char *param_2,undefined4 param_3,int param_4)

{
  uint uVar1;
  char *pcVar2;
  
  if (param_2 != (char *)0x0) {
    do {
      if (*(long *)(param_2 + 0x18) != 0) {
        uVar1 = *(uint *)(param_2 + 4);
        if ((param_4 != 0) || ((uVar1 >> 0x12 & 1) == 0)) {
          pcVar2 = "w";
          if ((*(long *)(param_2 + 0x28) == 0) && (pcVar2 = "s", *(long *)(param_2 + 0x20) != 0)) {
            pcVar2 = "a";
          }
          sqlite3VdbeMultiLoad
                    (param_1,1,"sissii",*(undefined8 *)(param_2 + 0x38),param_3,pcVar2,
                     *(undefined8 *)(pragmaFunclistLine_azEnc + ((ulong)uVar1 & 3) * 8),
                     (long)*param_2,uVar1 & 0x3c0800 ^ 0x200000);
        }
      }
      param_2 = *(char **)(param_2 + 0x10);
    } while (param_2 != (char *)0x0);
  }
  return;
}

