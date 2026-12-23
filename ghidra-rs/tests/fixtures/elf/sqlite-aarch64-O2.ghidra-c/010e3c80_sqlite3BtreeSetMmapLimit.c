
void sqlite3BtreeSetMmapLimit(long *param_1,long param_2)

{
  code *pcVar1;
  long lVar2;
  int *piVar3;
  code *pcVar4;
  long local_18;
  
  lVar2 = *(long *)param_1[1];
  ((long *)param_1[1])[1] = *param_1;
  *(long *)(lVar2 + 0xa0) = param_2;
  piVar3 = (int *)**(undefined8 **)(lVar2 + 0x48);
  if ((piVar3 != (int *)0x0) && (2 < *piVar3)) {
    pcVar1 = getPageMMap;
    if (param_2 < 1) {
      pcVar1 = getPageNormal;
    }
    pcVar4 = *(code **)(piVar3 + 0x14);
    if (*(int *)(lVar2 + 0x30) != 0) {
      pcVar1 = getPageError;
    }
    *(bool *)(lVar2 + 0x1b) = 0 < param_2;
    *(code **)(lVar2 + 0x108) = pcVar1;
    local_18 = param_2;
    (*pcVar4)(*(undefined8 **)(lVar2 + 0x48),0x12,&local_18);
  }
  return;
}

