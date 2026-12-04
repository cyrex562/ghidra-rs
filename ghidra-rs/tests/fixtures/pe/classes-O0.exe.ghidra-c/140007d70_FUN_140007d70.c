
undefined8 FUN_140007d70(void)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 uVar3;
  
  plVar2 = (longlong *)FUN_140038b50();
  if (((plVar2 == (longlong *)0x0) || (lVar1 = *plVar2, lVar1 == 0)) ||
     (*(ulonglong *)(lVar1 + 0x60) >> 8 != 0x434c4e47432b2b)) {
    uVar3 = 0;
  }
  else {
    uVar3 = *(undefined8 *)(lVar1 + 0x10);
  }
  return uVar3;
}

