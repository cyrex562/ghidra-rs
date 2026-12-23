
int FUN_140077740(longlong param_1,longlong param_2,uint param_3,int param_4,int param_5,
                 byte param_6)

{
  longlong *plVar1;
  char cVar2;
  char *pcVar3;
  
  FUN_14007ac70(*(longlong **)(param_1 + 0x10),param_2,param_4,param_3,param_5);
  if (param_6 != 0) {
    plVar1 = *(longlong **)(param_1 + 0x10);
    if (*(char *)(*plVar1 + 99) == '\0') {
      pcVar3 = (char *)(plVar1[0x12] + (longlong)(int)plVar1[0x13] * 0x18 + -0x18);
      cVar2 = *pcVar3;
    }
    else {
      pcVar3 = &DAT_14011eb68;
      cVar2 = DAT_14011eb68;
    }
    if (cVar2 == '\\') {
      *(ushort *)(pcVar3 + 2) = (ushort)param_6;
    }
  }
  return param_5;
}

