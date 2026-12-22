
void sqlite3BtreeUpdateMeta_isra_0(undefined8 param_1,long param_2,int param_3,uint param_4)

{
  long lVar1;
  int iVar2;
  
  *(undefined8 *)(param_2 + 8) = param_1;
  lVar1 = *(long *)(*(long *)(param_2 + 0x18) + 0x50);
  iVar2 = sqlite3PagerWrite(*(undefined8 *)(*(long *)(param_2 + 0x18) + 0x70));
  if (iVar2 == 0) {
    *(uint *)(lVar1 + (param_3 * 4 + 0x24)) =
         param_4 >> 0x18 | (param_4 & 0xff0000) >> 8 | (param_4 & 0xff00) << 8 | param_4 << 0x18;
    if (param_3 == 7) {
      *(char *)(param_2 + 0x22) = (char)param_4;
      return;
    }
  }
  return;
}

