
undefined8 FUN_1400104b0(char *param_1,char *param_2,undefined8 *param_3)

{
  longlong *plVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined1 auVar5 [16];
  
  uVar3 = *param_3;
  uVar4 = param_3[1];
  plVar1 = (longlong *)(&DAT_14006f500 + (ulonglong)((uint)param_1 & 0x1f0) * 8);
  do {
    LOCK();
    lVar2 = *plVar1;
    *plVar1 = 1;
    UNLOCK();
  } while (lVar2 != 0);
  auVar5[0] = -(*param_1 == *param_2);
  auVar5[1] = -(param_1[1] == param_2[1]);
  auVar5[2] = -(param_1[2] == param_2[2]);
  auVar5[3] = -(param_1[3] == param_2[3]);
  auVar5[4] = -(param_1[4] == param_2[4]);
  auVar5[5] = -(param_1[5] == param_2[5]);
  auVar5[6] = -(param_1[6] == param_2[6]);
  auVar5[7] = -(param_1[7] == param_2[7]);
  auVar5[8] = -(param_1[8] == param_2[8]);
  auVar5[9] = -(param_1[9] == param_2[9]);
  auVar5[10] = -(param_1[10] == param_2[10]);
  auVar5[0xb] = -(param_1[0xb] == param_2[0xb]);
  auVar5[0xc] = -(param_1[0xc] == param_2[0xc]);
  auVar5[0xd] = -(param_1[0xd] == param_2[0xd]);
  auVar5[0xe] = -(param_1[0xe] == param_2[0xe]);
  auVar5[0xf] = -(param_1[0xf] == param_2[0xf]);
  if ((ushort)((ushort)(SUB161(auVar5 >> 7,0) & 1) | (ushort)(SUB161(auVar5 >> 0xf,0) & 1) << 1 |
               (ushort)(SUB161(auVar5 >> 0x17,0) & 1) << 2 |
               (ushort)(SUB161(auVar5 >> 0x1f,0) & 1) << 3 |
               (ushort)(SUB161(auVar5 >> 0x27,0) & 1) << 4 |
               (ushort)(SUB161(auVar5 >> 0x2f,0) & 1) << 5 |
               (ushort)(SUB161(auVar5 >> 0x37,0) & 1) << 6 |
               (ushort)(SUB161(auVar5 >> 0x3f,0) & 1) << 7 |
               (ushort)(SUB161(auVar5 >> 0x47,0) & 1) << 8 |
               (ushort)(SUB161(auVar5 >> 0x4f,0) & 1) << 9 |
               (ushort)(SUB161(auVar5 >> 0x57,0) & 1) << 10 |
               (ushort)(SUB161(auVar5 >> 0x5f,0) & 1) << 0xb |
               (ushort)(SUB161(auVar5 >> 0x67,0) & 1) << 0xc |
               (ushort)(SUB161(auVar5 >> 0x6f,0) & 1) << 0xd |
               (ushort)(SUB161(auVar5 >> 0x77,0) & 1) << 0xe | (ushort)(auVar5[0xf] >> 7) << 0xf) ==
      0xffff) {
    *(undefined8 *)param_1 = uVar3;
    *(undefined8 *)(param_1 + 8) = uVar4;
    *plVar1 = 0;
    return 1;
  }
  uVar3 = *(undefined8 *)(param_1 + 8);
  *(undefined8 *)param_2 = *(undefined8 *)param_1;
  *(undefined8 *)(param_2 + 8) = uVar3;
  *plVar1 = 0;
  return 0;
}

