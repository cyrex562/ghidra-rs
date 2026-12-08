
undefined8 FUN_140002110(ulonglong param_1)

{
  code *pcVar1;
  undefined1 *puVar2;
  undefined1 auStack_48 [8];
  undefined1 auStack_40 [24];
  longlong local_28;
  ulonglong local_20;
  
  local_20 = param_1 + 0x27;
  if (local_20 <= param_1) {
    FUN_1400046a0();
  }
  local_28 = FUN_1400040c0(local_20);
  puVar2 = auStack_48;
  if (local_28 == 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(5);
    puVar2 = auStack_40;
  }
  *(ulonglong *)(puVar2 + 0x30) = *(longlong *)(puVar2 + 0x20) + 0x27U & 0xffffffffffffffe0;
  *(undefined8 *)(*(longlong *)(puVar2 + 0x30) + -8) = *(undefined8 *)(puVar2 + 0x20);
  return *(undefined8 *)(puVar2 + 0x30);
}

