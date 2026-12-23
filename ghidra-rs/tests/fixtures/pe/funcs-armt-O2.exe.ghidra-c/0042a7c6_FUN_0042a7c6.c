
void FUN_0042a7c6(undefined4 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 int param_6,uint param_7,uint param_8,uint param_9,int param_10)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar6 = (uint)((ulonglong)param_5 * (ulonglong)param_7);
  uVar4 = (uint)((ulonglong)param_9 * (ulonglong)param_3);
  uVar5 = (uint)((ulonglong)param_7 * (ulonglong)param_3 >> 0x20);
  lVar2 = (ulonglong)param_8 * (ulonglong)param_4 +
          CONCAT44(param_6 * param_7 +
                   param_5 * param_8 + (int)((ulonglong)param_5 * (ulonglong)param_7 >> 0x20) +
                   param_10 * param_3 +
                   param_9 * param_4 + (int)((ulonglong)param_9 * (ulonglong)param_3 >> 0x20) +
                   (uint)CARRY4(uVar4,uVar6),uVar4 + uVar6);
  lVar1 = (ulonglong)param_8 * (ulonglong)param_3;
  uVar7 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar3 = (ulonglong)param_7 * (ulonglong)param_4 + (lVar2 << 0x20 | (ulonglong)uVar5);
  uVar4 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar6 = (uint)((ulonglong)param_7 * (ulonglong)param_4 >> 0x20);
  *param_1 = (int)((ulonglong)param_7 * (ulonglong)param_3);
  *(longlong *)(param_1 + 1) = lVar1 + lVar3;
  param_1[3] = (int)((ulonglong)lVar2 >> 0x20) +
               (uint)(CARRY4(uVar6,(uint)lVar2) ||
                     CARRY4(uVar6 + (uint)lVar2,
                            (uint)CARRY4((uint)((ulonglong)param_7 * (ulonglong)param_4),uVar5))) +
               (uint)(CARRY4(uVar4,uVar7) ||
                     CARRY4(uVar4 + uVar7,(uint)CARRY4((uint)lVar3,(uint)lVar1)));
  return;
}

