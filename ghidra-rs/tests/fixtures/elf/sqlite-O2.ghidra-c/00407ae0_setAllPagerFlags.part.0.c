
void setAllPagerFlags_part_0(long param_1)

{
  byte bVar1;
  uint uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long lVar5;
  long lVar6;
  
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    lVar5 = *(long *)(param_1 + 0x20);
    lVar6 = (ulong)*(uint *)(param_1 + 0x28) * 0x20 + lVar5;
    do {
      puVar3 = *(undefined8 **)(lVar5 + 8);
      if (puVar3 != (undefined8 *)0x0) {
        uVar2 = *(uint *)(param_1 + 0x30);
        bVar1 = *(byte *)(lVar5 + 0x10);
        puVar4 = (undefined8 *)puVar3[1];
        puVar4[1] = *puVar3;
        sqlite3PagerSetFlags(*puVar4,uVar2 & 0x38 | (uint)bVar1);
      }
      lVar5 = lVar5 + 0x20;
    } while (lVar5 != lVar6);
  }
  return;
}

