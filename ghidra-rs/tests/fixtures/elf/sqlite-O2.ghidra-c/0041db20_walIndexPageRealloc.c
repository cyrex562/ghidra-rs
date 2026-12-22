
ulong walIndexPageRealloc(long param_1,int param_2,long *param_3)

{
  undefined8 *puVar1;
  char cVar2;
  int iVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  void *__s;
  void *pvVar7;
  
  if (param_2 < *(int *)(param_1 + 0x28)) {
    puVar1 = (undefined8 *)(*(long *)(param_1 + 0x30) + (long)param_2 * 8);
    cVar2 = *(char *)(param_1 + 0x3f);
  }
  else {
    lVar6 = sqlite3Realloc(*(long *)(param_1 + 0x30));
    if (lVar6 == 0) {
      uVar4 = 7;
      lVar6 = 0;
      goto LAB_0041db8f;
    }
    memset((void *)(lVar6 + (long)*(int *)(param_1 + 0x28) * 8),0,
           (long)((param_2 + 1) - *(int *)(param_1 + 0x28)) << 3);
    *(int *)(param_1 + 0x28) = param_2 + 1;
    *(long *)(param_1 + 0x30) = lVar6;
    puVar1 = (undefined8 *)(lVar6 + (long)param_2 * 8);
    cVar2 = *(char *)(param_1 + 0x3f);
  }
  if (cVar2 == '\x02') {
    __s = (void *)sqlite3Malloc(0x8000);
    pvVar7 = (void *)0x0;
    if (__s != (void *)0x0) {
      pvVar7 = memset(__s,0,0x8000);
    }
    lVar6 = *(long *)(param_1 + 0x30);
    *puVar1 = pvVar7;
    lVar6 = *(long *)(lVar6 + (long)param_2 * 8);
    *param_3 = lVar6;
    return (ulong)(-(uint)(lVar6 == 0) & 7);
  }
  lVar6 = (long)param_2;
  uVar4 = (**(code **)(**(long **)(param_1 + 8) + 0x68))
                    (*(long **)(param_1 + 8),param_2,0x8000,*(undefined1 *)(param_1 + 0x40));
  if ((int)uVar4 == 0) {
    if ((param_2 < 1) || (DAT_004d92f0 == (code *)0x0)) {
      *param_3 = *(long *)(*(long *)(param_1 + 0x30) + lVar6 * 8);
      return uVar4;
    }
    iVar3 = (*DAT_004d92f0)(600);
    lVar6 = *(long *)(*(long *)(param_1 + 0x30) + lVar6 * 8);
    uVar4 = (ulong)(-(uint)(iVar3 != 0) & 7);
  }
  else {
    lVar6 = *(long *)(*(long *)(param_1 + 0x30) + lVar6 * 8);
    if ((char)uVar4 == '\b') {
      *(byte *)(param_1 + 0x42) = *(byte *)(param_1 + 0x42) | 2;
      *param_3 = lVar6;
      uVar5 = uVar4 & 0xffffffff;
      if ((int)uVar4 == 8) {
        uVar5 = 0;
      }
      return uVar5;
    }
  }
LAB_0041db8f:
  *param_3 = lVar6;
  return uVar4;
}

