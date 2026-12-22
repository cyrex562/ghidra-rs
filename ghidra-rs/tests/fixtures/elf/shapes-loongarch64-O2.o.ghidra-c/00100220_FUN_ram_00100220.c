
ulong FUN_ram_00100220(void)

{
  long lVar1;
  ulong uVar2;
  long unaff_s1;
  
  lVar1 = FUN_ram_00100220();
  if (lVar1 == 0) {
    uVar2 = 1;
  }
  else {
    lVar1 = FUN_ram_00100234(unaff_s1 + 0x30);
    uVar2 = -(ulong)(lVar1 != 0) | 2;
  }
  return uVar2;
}

