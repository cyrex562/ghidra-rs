
long _start(undefined8 param_1)

{
  int iVar1;
  int extraout_a1_lo;
  undefined8 uStack0000000000000000;
  undefined1 uStack0000000000000008;
  
  FUN_ram_01011f70(main,uStack0000000000000000,&uStack0000000000000008,0,0,param_1,
                   &uStack0000000000000000);
  iVar1 = FUN_ram_01011f80();
  return (long)((iVar1 - extraout_a1_lo) * (iVar1 - extraout_a1_lo) +
               (iVar1 - extraout_a1_lo) * (iVar1 - extraout_a1_lo));
}

