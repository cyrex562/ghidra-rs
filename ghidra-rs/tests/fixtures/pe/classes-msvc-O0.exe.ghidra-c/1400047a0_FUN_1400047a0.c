
void FUN_1400047a0(undefined8 *param_1)

{
  bool bVar1;
  undefined1 local_28 [8];
  undefined8 *local_20;
  undefined8 local_18;
  
  local_20 = param_1;
  FUN_140002550();
  bVar1 = FUN_140004440((longlong)local_20);
  if (bVar1) {
    local_18 = FUN_140004420(param_1);
    FUN_1400043e0(local_18,(void *)*local_20,local_20[3]);
    FUN_140003960();
  }
  local_20[2] = 0;
  local_20[3] = 0xf;
  local_28[0] = 0;
  FUN_140004970((undefined1 *)local_20,local_28);
  return;
}

