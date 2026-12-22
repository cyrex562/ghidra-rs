
int pager_wait_on_lock(long param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  
  while( true ) {
    bVar1 = *(byte *)(param_1 + 0x16);
    if ((bVar1 != 5) && (param_2 <= (int)(uint)bVar1)) {
      return 0;
    }
    if (*(char *)(param_1 + 0x11) != '\0') break;
    iVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x38))(*(long **)(param_1 + 0x48),param_2);
    if (iVar2 == 0) {
      bVar1 = *(byte *)(param_1 + 0x16);
      break;
    }
    if (iVar2 != 5) {
      return iVar2;
    }
    iVar2 = (**(code **)(param_1 + 0xe0))(*(undefined8 *)(param_1 + 0xe8));
    if (iVar2 == 0) {
      return 5;
    }
  }
  if ((param_2 == 4) || (bVar1 != 5)) {
    *(char *)(param_1 + 0x16) = (char)param_2;
  }
  return 0;
}

