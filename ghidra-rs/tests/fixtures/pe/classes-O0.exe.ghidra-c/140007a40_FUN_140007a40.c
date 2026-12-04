
longlong FUN_140007a40(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined *puVar1;
  
  *(undefined8 *)(param_1 + -0x98) = 0;
  puVar1 = FUN_140005af0();
  *(undefined **)(param_1 + -0x80) = puVar1;
  puVar1 = FUN_140005b90();
  *(undefined **)(param_1 + -0x78) = puVar1;
  *(undefined8 *)(param_1 + -0x90) = param_2;
  *(undefined8 *)(param_1 + -0x88) = param_3;
  *(undefined8 *)(param_1 + -0x40) = 0x434c4e47432b2b00;
  *(code **)(param_1 + -0x38) = FUN_140007ac0;
  return param_1 + -0xa0;
}

