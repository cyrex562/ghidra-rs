
int cellSizePtrNoPayload(undefined8 param_1,long param_2)

{
  char *pcVar2;
  char *pcVar1;
  
  pcVar2 = (char *)(param_2 + 4);
  do {
    pcVar1 = pcVar2 + 1;
    if (-1 < *pcVar2) break;
    pcVar2 = pcVar1;
  } while (pcVar1 < (char *)(param_2 + 0xdU));
  return (int)pcVar1 - (int)param_2;
}

