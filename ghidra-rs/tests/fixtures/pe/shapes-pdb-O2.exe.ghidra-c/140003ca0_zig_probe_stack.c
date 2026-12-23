
undefined1 __cdecl zig_probe_stack(void)

{
  undefined1 in_AL;
  undefined7 in_register_00000001;
  ulonglong uVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  undefined1 auStack_8 [8];
  
  puVar3 = auStack_8;
  uVar1 = CONCAT71(in_register_00000001,in_AL);
  puVar2 = auStack_8;
  if (0xfff < uVar1) {
    do {
      puVar3 = puVar2 + -0x1000;
      *(undefined4 *)(puVar2 + -0xff0) = *(undefined4 *)(puVar2 + -0xff0);
      uVar1 = uVar1 - 0x1000;
      puVar2 = puVar2 + -0x1000;
    } while (0x1000 < uVar1);
  }
  *(undefined4 *)(puVar3 + (0x10 - uVar1)) = *(undefined4 *)(puVar3 + (0x10 - uVar1));
  return in_AL;
}

