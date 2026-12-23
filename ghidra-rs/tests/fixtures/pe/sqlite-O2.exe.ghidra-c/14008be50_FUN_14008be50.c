
void FUN_14008be50(longlong *param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  byte local_48 [24];
  
  lVar1 = *(longlong *)(*(longlong *)(*param_1 + 0x20) + (longlong)param_2 * 0x20);
  FUN_140005f30(0x18,(longlong)local_48,(undefined1 (*) [16])"sqlite_stat%d",4.94065645841247e-324);
  lVar2 = FUN_14001a970(*param_1,local_48,lVar1);
  if (lVar2 != 0) {
    FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",lVar1,local_48);
  }
  FUN_140005f30(0x18,(longlong)local_48,(undefined1 (*) [16])"sqlite_stat%d",9.88131291682493e-324);
  lVar2 = FUN_14001a970(*param_1,local_48,lVar1);
  if (lVar2 != 0) {
    FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",lVar1,local_48);
  }
  FUN_140005f30(0x18,(longlong)local_48,(undefined1 (*) [16])"sqlite_stat%d",1.48219693752374e-323);
  lVar2 = FUN_14001a970(*param_1,local_48,lVar1);
  if (lVar2 != 0) {
    FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",lVar1,local_48);
  }
  FUN_140005f30(0x18,(longlong)local_48,(undefined1 (*) [16])"sqlite_stat%d",1.97626258336499e-323);
  lVar2 = FUN_14001a970(*param_1,local_48,lVar1);
  if (lVar2 != 0) {
    FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",lVar1,local_48);
  }
  return;
}

