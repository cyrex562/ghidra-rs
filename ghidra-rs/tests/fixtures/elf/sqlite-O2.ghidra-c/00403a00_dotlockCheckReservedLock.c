
undefined8 dotlockCheckReservedLock(long param_1,uint *param_2)

{
  int iVar1;
  
  iVar1 = (*(code *)PTR_access_004db238)(*(undefined8 *)(param_1 + 0x28),0);
  *param_2 = (uint)(iVar1 == 0);
  return 0;
}

