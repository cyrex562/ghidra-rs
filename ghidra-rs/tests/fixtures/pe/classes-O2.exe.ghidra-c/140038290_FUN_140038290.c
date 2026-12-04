
void FUN_140038290(undefined8 *param_1,longlong *param_2,byte param_3)

{
  char *pcVar1;
  char *pcVar2;
  char *pcVar3;
  
  pcVar1 = (char *)*param_2;
  pcVar2 = (char *)param_2[1];
  pcVar3 = pcVar1;
  if (((pcVar1 != pcVar2 & param_3) == 1) && (*pcVar1 == 'n')) {
    pcVar3 = pcVar1 + 1;
    *param_2 = (longlong)pcVar3;
  }
  if ((pcVar2 == pcVar3) || (9 < (int)*pcVar3 - 0x30U)) {
    *param_1 = 0;
    param_1[1] = 0;
    return;
  }
  do {
    if (9 < (int)*pcVar3 - 0x30U) goto LAB_1400382fd;
    pcVar3 = pcVar3 + 1;
    *param_2 = (longlong)pcVar3;
  } while (pcVar3 != pcVar2);
  pcVar3 = pcVar2;
LAB_1400382fd:
  *param_1 = pcVar1;
  param_1[1] = (longlong)pcVar3 - (longlong)pcVar1;
  return;
}

