
void pragmaFunclistLine(undefined8 param_1,char *param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  char *pcVar2;
  
  if (param_2 == (char *)0x0) {
    return;
  }
  do {
    if ((*(long *)(param_2 + 0x18) != 0) &&
       ((uVar1 = *(uint *)(param_2 + 4), (uVar1 & 0x40000) == 0 || (((param_4 ^ 1) & 1) == 0)))) {
      pcVar2 = "w";
      if ((*(long *)(param_2 + 0x28) == 0) && (pcVar2 = "a", *(long *)(param_2 + 0x20) == 0)) {
        pcVar2 = "s";
      }
      sqlite3VdbeMultiLoad
                (param_1,1,"sissii",*(undefined8 *)(param_2 + 0x38),param_3,pcVar2,
                 *(undefined8 *)(azEnc_32 + (ulong)(uVar1 & 3) * 8),(int)*param_2,
                 uVar1 & 0x3c0800 ^ 0x200000);
    }
    param_2 = *(char **)(param_2 + 0x10);
  } while (param_2 != (char *)0x0);
  return;
}

