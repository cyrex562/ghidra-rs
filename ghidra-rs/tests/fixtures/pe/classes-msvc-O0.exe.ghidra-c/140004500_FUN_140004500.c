
void FUN_140004500(undefined8 param_1,undefined1 *param_2)

{
  undefined1 local_38 [8];
  undefined1 *local_30;
  undefined8 local_28;
  void *local_20;
  void *local_18;
  
  local_30 = param_2;
  local_28 = param_1;
  local_18 = (void *)FUN_1400024d0(param_1);
  local_20 = (void *)FUN_1400024d0(param_2);
  memcpy(local_18,local_20,0x20);
  *(undefined8 *)(local_30 + 0x10) = 0;
  *(undefined8 *)(local_30 + 0x18) = 0xf;
  FUN_140002550();
  local_38[0] = 0;
  FUN_140004970(local_30,local_38);
  return;
}

