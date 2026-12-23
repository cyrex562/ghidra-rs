
undefined8 FUN_140001100(undefined8 param_1,uint param_2,undefined8 *param_3,undefined8 *param_4)

{
  undefined *puVar1;
  ulonglong uVar2;
  
  if (0 < (int)param_2) {
    puVar1 = (undefined *)*param_3;
    if (puVar1 == (undefined *)0x0) {
      puVar1 = &DAT_1400fa029;
    }
    FUN_1400d1cf0("%s%s=%s",&DAT_1400fa028,*param_4,puVar1);
    if (param_2 != 1) {
      uVar2 = 1;
      do {
        puVar1 = (undefined *)param_3[uVar2];
        if (puVar1 == (undefined *)0x0) {
          puVar1 = &DAT_1400fa029;
        }
        FUN_1400d1cf0("%s%s=%s",&DAT_1400fa026,param_4[uVar2],puVar1);
        uVar2 = uVar2 + 1;
      } while (param_2 != uVar2);
    }
  }
  putchar(10);
  return 0;
}

