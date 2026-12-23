
undefined8 FUN_14007cd10(int *param_1,int *param_2,uint param_3)

{
  char cVar1;
  undefined7 extraout_var;
  undefined8 uVar2;
  longlong lVar3;
  longlong lVar4;
  
  uVar2 = 0;
  if (param_1 != (int *)0x0 || param_2 != (int *)0x0) {
    if (((param_1 == (int *)0x0) || (param_2 == (int *)0x0)) || (*param_1 != *param_2)) {
LAB_14007cd87:
      uVar2 = 1;
    }
    else if (0 < *param_1) {
      lVar3 = 0x18;
      lVar4 = 0;
      do {
        if (*(char *)((longlong)param_1 + lVar3) != *(char *)((longlong)param_2 + lVar3))
        goto LAB_14007cd87;
        cVar1 = FUN_14007c680((longlong *)0x0,*(byte **)((longlong)param_1 + lVar3 + -0x10),
                              *(byte **)((longlong)param_2 + lVar3 + -0x10),(ulonglong)param_3);
        if ((int)CONCAT71(extraout_var,cVar1) != 0) {
          return CONCAT71(extraout_var,cVar1);
        }
        lVar4 = lVar4 + 1;
        lVar3 = lVar3 + 0x20;
        uVar2 = 0;
      } while (lVar4 < *param_1);
    }
  }
  return uVar2;
}

