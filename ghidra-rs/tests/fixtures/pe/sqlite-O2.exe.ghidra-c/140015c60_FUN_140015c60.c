
undefined1 * FUN_140015c60(int *param_1,uint param_2)

{
  longlong lVar1;
  char *pcVar2;
  undefined8 *puVar3;
  
  if (((int)param_2 < 0) || (*param_1 <= (int)param_2)) {
    pcVar2 = (char *)0x0;
  }
  else {
    lVar1 = *(longlong *)
             (*(longlong *)(*(longlong *)(param_1 + 0x18) + 0x20) +
             (longlong)*(int *)(*(longlong *)(param_1 + 2) + 8 + (ulonglong)param_2 * 0xc) * 0x38);
    pcVar2 = "BINARY";
    if (*(longlong *)(lVar1 + 0x10) != 0) {
      puVar3 = (undefined8 *)FUN_140015cd0(*(ulonglong **)(param_1 + 0x1a),lVar1);
      pcVar2 = "BINARY";
      if (puVar3 != (undefined8 *)0x0) {
        pcVar2 = (char *)*puVar3;
      }
    }
  }
  return pcVar2;
}

