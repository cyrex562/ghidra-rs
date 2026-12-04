
void FUN_1400030f0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  undefined8 uVar2;
  ulonglong *puVar3;
  longlong unaff_RSI;
  
  plVar1 = (longlong *)FUN_140036100();
  if ((plVar1 != (longlong *)0x0) && (unaff_RSI = *plVar1, unaff_RSI != 0)) goto LAB_140003116;
  do {
    FUN_140003190(PTR_FUN_14006f058,param_2,param_3,param_4);
LAB_140003116:
    uVar2 = FUN_140004f00((ulonglong *)(unaff_RSI + 0x60));
  } while ((char)uVar2 == '\0');
  puVar3 = (ulonglong *)FUN_140003190(*(undefined **)(unaff_RSI + 0x28),param_2,param_3,param_4);
                    /* WARNING: Subroutine does not return */
  FUN_140001c20(puVar3);
}

