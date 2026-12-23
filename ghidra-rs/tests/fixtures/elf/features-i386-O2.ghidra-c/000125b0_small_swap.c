
void small_swap(undefined4 *param_1,uint param_2)

{
  undefined1 auVar1 [16];
  
  auVar1 = pshuflw(ZEXT416(param_2),ZEXT416(param_2),0xe1);
  *param_1 = auVar1._0_4_;
  return;
}

