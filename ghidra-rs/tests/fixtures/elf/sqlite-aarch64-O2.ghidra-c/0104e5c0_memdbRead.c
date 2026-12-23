
undefined8 memdbRead(long param_1,____u8 param_2,int param_3,long param_4)

{
  undefined8 uVar1;
  usize uVar2;
  long *plVar3;
  
  plVar3 = *(long **)(param_1 + 8);
  uVar2 = (usize)param_3;
  if (*plVar3 < (long)(param_4 + uVar2)) {
    fastMemset(param_2,0,uVar2);
    uVar2 = *plVar3 - param_4;
    if (uVar2 != 0 && param_4 <= *plVar3) {
      memcpyFast(param_2,(____const_u8)(plVar3[3] + param_4),uVar2);
    }
    uVar1 = 0x20a;
  }
  else {
    memcpyFast(param_2,(____const_u8)(plVar3[3] + param_4),uVar2);
    uVar1 = 0;
  }
  return uVar1;
}

