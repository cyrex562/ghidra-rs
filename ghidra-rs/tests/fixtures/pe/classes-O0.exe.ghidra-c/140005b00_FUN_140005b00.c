
void FUN_140005b00(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  undefined8 uVar2;
  ulonglong *puVar3;
  longlong unaff_RSI;
  
  plVar1 = (longlong *)FUN_140038b50();
  if ((plVar1 != (longlong *)0x0) && (unaff_RSI = *plVar1, unaff_RSI != 0)) goto LAB_140005b26;
  do {
    FUN_140005ba0(PTR_FUN_140072058,param_2,param_3,param_4);
LAB_140005b26:
    uVar2 = FUN_140007910((ulonglong *)(unaff_RSI + 0x60));
  } while ((char)uVar2 == '\0');
  puVar3 = (ulonglong *)FUN_140005ba0(*(undefined **)(unaff_RSI + 0x28),param_2,param_3,param_4);
                    /* WARNING: Subroutine does not return */
  FUN_140002df0(puVar3);
}

