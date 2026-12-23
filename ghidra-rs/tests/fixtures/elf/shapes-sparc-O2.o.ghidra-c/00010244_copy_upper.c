
/* WARNING: Removing unreachable block (ram,0x00010244) */
/* WARNING: Removing unreachable block (ram,0x00010248) */

undefined8 copy_upper(char *param_1,char *param_2)

{
  char *pcVar1;
  char *pcVar2;
  char cVar3;
  
  pcVar1 = param_2;
  FUN_00010248();
  pcVar2 = (char *)0x1;
  if (pcVar1 + 1 != (char *)0x0 && pcVar1 != (char *)0x0) {
    pcVar2 = pcVar1 + 1;
  }
  do {
    cVar3 = *param_2;
    if ((byte)(cVar3 + 0x9fU) < 0x1a) {
      cVar3 = cVar3 + -0x20;
    }
    *param_1 = cVar3;
    pcVar2 = pcVar2 + -1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (pcVar2 != (char *)0x0);
  return CONCAT44(param_2,param_1);
}

