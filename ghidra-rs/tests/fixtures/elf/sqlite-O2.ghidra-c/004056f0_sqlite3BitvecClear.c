
void sqlite3BitvecClear(uint *param_1,int param_2,uint *param_3)

{
  uint *puVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  uint uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  
  if (param_1 != (uint *)0x0) {
    uVar5 = param_2 - 1;
    do {
      uVar2 = param_1[2];
      if (uVar2 == 0) {
        if (*param_1 < 0xf81) {
          *(byte *)((long)param_1 + (ulong)(uVar5 >> 3) + 0x10) =
               *(byte *)((long)param_1 + (ulong)(uVar5 >> 3) + 0x10) & ~(byte)(1 << (uVar5 & 7));
          return;
        }
        puVar1 = param_3 + 0x7c;
        *(undefined8 *)param_3 = *(undefined8 *)(param_1 + 4);
        *(undefined8 *)(param_3 + 0x7a) = *(undefined8 *)(param_1 + 0x7e);
        lVar3 = (long)param_3 - (long)((ulong)(param_3 + 2) & 0xfffffffffffffff8);
        puVar6 = (undefined8 *)((long)param_1 + (0x10 - lVar3));
        puVar7 = (undefined8 *)((ulong)(param_3 + 2) & 0xfffffffffffffff8);
        for (uVar4 = (ulong)((int)lVar3 + 0x1f0U >> 3); uVar4 != 0; uVar4 = uVar4 - 1) {
          *puVar7 = *puVar6;
          puVar6 = puVar6 + 1;
          puVar7 = puVar7 + 1;
        }
        param_1[4] = 0;
        param_1[5] = 0;
        param_1[0x7e] = 0;
        param_1[0x7f] = 0;
        puVar6 = (undefined8 *)((ulong)(param_1 + 6) & 0xfffffffffffffff8);
        for (uVar4 = (ulong)(((int)param_1 -
                             (int)(undefined8 *)((ulong)(param_1 + 6) & 0xfffffffffffffff8)) +
                             0x200U >> 3); uVar4 != 0; uVar4 = uVar4 - 1) {
          *puVar6 = 0;
          puVar6 = puVar6 + 1;
        }
        param_1[1] = 0;
        do {
          uVar2 = *param_3;
          if ((uVar2 != 0) && (uVar2 != uVar5 + 1)) {
            param_1[1] = param_1[1] + 1;
            uVar4 = (ulong)((uVar2 - 1) % 0x7c);
            while (param_1[uVar4 + 4] != 0) {
              uVar4 = uVar4 + 1;
              if ((int)uVar4 == 0x7c) {
                uVar4 = 0;
              }
            }
            param_1[(uVar4 & 0xffffffff) + 4] = *param_3;
          }
          param_3 = param_3 + 1;
        } while (puVar1 != param_3);
        return;
      }
      uVar4 = (ulong)uVar5;
      uVar5 = uVar5 % uVar2;
      param_1 = *(uint **)(param_1 + (uVar4 / uVar2) * 2 + 4);
    } while (param_1 != (uint *)0x0);
  }
  return;
}

