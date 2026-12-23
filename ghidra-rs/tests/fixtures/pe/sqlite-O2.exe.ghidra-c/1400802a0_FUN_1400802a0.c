
char * FUN_1400802a0(char *param_1)

{
  char cVar1;
  char *pcVar2;
  char *pcVar3;
  
  cVar1 = *param_1;
  if ((byte)(cVar1 - 0x2bU) < 2) {
    pcVar2 = FUN_1400802a0(*(char **)(param_1 + 0x18));
    pcVar3 = FUN_1400802a0(*(char **)(param_1 + 0x10));
    if (((*(uint *)(pcVar3 + 4) & 0x10000001) == 0x10000000) ||
       ((*(uint *)(pcVar2 + 4) & 0x20000001) == 0x20000000)) {
      param_1 = pcVar3;
      if (cVar1 == ',') {
        param_1 = pcVar2;
      }
    }
    else if ((((*(uint *)(pcVar3 + 4) & 0x20000001) == 0x20000000) ||
             ((*(uint *)(pcVar2 + 4) & 0x10000001) == 0x10000000)) &&
            (param_1 = pcVar2, cVar1 == ',')) {
      param_1 = pcVar3;
    }
  }
  return param_1;
}

