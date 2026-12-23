
void FUN_14004cdd0(longlong param_1,int *param_2,byte *param_3,uint param_4,byte *param_5,
                  uint param_6)

{
  longlong *plVar1;
  
  plVar1 = *(longlong **)(param_1 + 0x18);
  if (*param_2 == 0) {
    FUN_1400417b0(*(longlong *)(*(longlong *)(param_1 + 0x10) + 0x28),param_6,param_5,
                  (longlong)plVar1);
    *param_2 = 1;
  }
  FUN_140042eb0(param_4,param_3,plVar1,0);
  return;
}

