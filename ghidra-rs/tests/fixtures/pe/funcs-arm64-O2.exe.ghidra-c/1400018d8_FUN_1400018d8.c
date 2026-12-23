
void FUN_1400018d8(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4,
                  undefined8 param_5)

{
  undefined4 local_38 [2];
  undefined8 local_30;
  undefined8 local_28;
  undefined8 uStack_20;
  undefined8 local_18;
  
  if (DAT_140030128 != (code *)0x0) {
    local_38[0] = param_4;
    local_30 = param_5;
    local_28 = param_1;
    uStack_20 = param_2;
    local_18 = param_3;
    (*DAT_140030128)(local_38);
  }
  return;
}

