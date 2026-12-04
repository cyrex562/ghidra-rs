
undefined8
FUN_14000e510(PEXCEPTION_RECORD param_1,PVOID param_2,undefined8 param_3,undefined8 *param_4,
             undefined *param_5)

{
  int iVar1;
  undefined8 uVar2;
  FILE *_File;
  code *pcVar3;
  char *pcVar4;
  undefined8 *ReturnValue;
  undefined ***pppuVar5;
  uint uVar6;
  _CONTEXT *ContextRecord;
  PUNWIND_HISTORY_TABLE HistoryTable;
  _CONTEXT local_b88;
  undefined **local_6b8;
  undefined *local_6b0;
  undefined8 local_6a8;
  undefined8 uStack_6a0;
  undefined8 local_698;
  code *pcStack_690;
  undefined8 local_688;
  undefined8 uStack_680;
  undefined8 local_678;
  undefined8 uStack_670;
  undefined8 local_668;
  undefined8 uStack_660;
  undefined8 local_658;
  undefined8 uStack_650;
  undefined8 local_648;
  undefined8 uStack_640;
  undefined8 *local_638;
  longlong lStack_630;
  undefined8 local_628;
  undefined8 *puStack_620;
  undefined8 local_618;
  undefined8 local_608 [154];
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined1 uStack_70;
  undefined7 uStack_6f;
  undefined1 uStack_68;
  undefined8 uStack_67;
  undefined8 *local_50;
  PVOID local_48;
  
  if (param_1->ExceptionCode != 0x20474343) {
    if ((param_1->ExceptionCode == 0x21474343) && ((param_1->ExceptionFlags & 0x20) != 0)) {
      *(ULONG_PTR *)(param_4[5] + 0x88) = param_1->ExceptionInformation[3];
    }
    return 1;
  }
  ReturnValue = (undefined8 *)param_1->ExceptionInformation[0];
  if ((((param_1->ExceptionFlags & 0x66) == 0) && (1 < param_1->NumberParameters)) &&
     (pppuVar5 = (undefined ***)param_1->ExceptionInformation[1], pppuVar5 != (undefined ***)0x0)) {
    uVar6 = (uint)param_1->ExceptionInformation[2];
  }
  else {
    local_6b8 = &PTR_FUN_140056fa0;
    local_6b0 = &DAT_14006f458;
    puStack_620 = &local_138;
    local_638 = local_608;
    local_6a8 = 0;
    uStack_6a0 = 0;
    local_698 = 0;
    pcStack_690 = (code *)0x0;
    local_688 = 0;
    uStack_680 = 0;
    local_678 = 0;
    uStack_670 = 0;
    local_668 = 0;
    uStack_660 = 0;
    local_658 = 0;
    uStack_650 = 0;
    local_648 = 0;
    uStack_640 = 0;
    lStack_630 = 0;
    local_628 = 0;
    local_618 = 0;
    local_138 = 0;
    uStack_130 = 0;
    local_128 = 0;
    uStack_120 = 0;
    local_118 = 0;
    uStack_110 = 0;
    local_108 = 0;
    uStack_100 = 0;
    local_f8 = 0;
    uStack_f0 = 0;
    local_e8 = 0;
    uStack_e0 = 0;
    local_d8 = 0;
    uStack_d0 = 0;
    local_c8 = 0;
    uStack_c0 = 0;
    local_b8 = 0;
    uStack_b0 = 0;
    local_a8 = 0;
    uStack_a0 = 0;
    local_98 = 0;
    uStack_90 = 0;
    local_88 = 0;
    uStack_80 = 0;
    local_78 = 0;
    uStack_70 = 0;
    uStack_6f = 0;
    uStack_68 = 0;
    uStack_67 = 0;
    FUN_140010230(local_638,(undefined8 *)param_4[5],0x4d0);
    pppuVar5 = &local_6b8;
    FUN_14000f0b0((longlong *)pppuVar5,0);
    uStack_660 = *param_4;
    local_658 = param_4[1];
    uStack_650 = param_4[2];
    local_648 = param_4[3];
    uStack_640 = param_4[4];
    local_638 = (undefined8 *)param_4[5];
    lStack_630 = param_4[6];
    local_698 = param_4[7];
    puStack_620 = (undefined8 *)param_4[8];
    local_618 = param_4[9];
    pcStack_690 = FUN_14000e920;
    if (lStack_630 == 0) {
      pcStack_690 = (code *)0x0;
    }
    local_628 = local_698;
    FUN_140036b90((longlong *)pppuVar5,-1,*param_4);
    if ((param_1->ExceptionFlags & 0x66) == 0) {
      uVar6 = (uint)(1 < param_1->NumberParameters) * 9 + 1;
    }
    else {
      uVar6 = (uint)((PVOID)param_1->ExceptionInformation[1] == param_2) * 4 + 2;
    }
  }
  iVar1 = (*(code *)param_5)(1,uVar6,*ReturnValue,ReturnValue,pppuVar5);
  pcVar3 = __acrt_iob_func_exref;
  if (iVar1 == 6) {
    if (1 < param_1->NumberParameters) {
      return 4;
    }
    if ((param_1->ExceptionFlags & 0x66) != 0) {
      uVar2 = __acrt_iob_func(2);
      pcVar4 = "Personality indicated exception handler in phase 2!";
      goto LAB_14000e902;
    }
    ReturnValue[3] = param_2;
    param_1->NumberParameters = 4;
    param_1->ExceptionInformation[1] = (ULONG_PTR)param_2;
    local_48 = (PVOID)*param_4;
    ContextRecord = (_CONTEXT *)param_4[5];
    HistoryTable = (PUNWIND_HISTORY_TABLE)param_4[8];
  }
  else {
    if (iVar1 != 7) {
      if (iVar1 != 8) {
        return 0;
      }
      if ((uVar6 & 4) == 0) {
        return 1;
      }
      uVar2 = __acrt_iob_func(2);
      pcVar4 = "Personality continued unwind at the target frame!";
      goto LAB_14000e902;
    }
    if ((param_1->ExceptionFlags & 0x66) == 0) {
      if (1 < param_1->NumberParameters) {
        return 4;
      }
      uVar2 = __acrt_iob_func(2);
      pcVar4 = "Personality installed context during phase 1!";
      goto LAB_14000e902;
    }
    ReturnValue[4] = param_4[4];
    FUN_140036b50((longlong *)&local_6b8,0,&local_50);
    FUN_140036b50((longlong *)&local_6b8,1,ReturnValue + 5);
    FUN_140036b50((longlong *)&local_6b8,0xffffffff,&local_48);
    param_1->ExceptionCode = 0x21474343;
    param_1->ExceptionInformation[2] = param_4[4];
    param_1->ExceptionInformation[3] = ReturnValue[5];
    HistoryTable = (PUNWIND_HISTORY_TABLE)param_4[8];
    ContextRecord = &local_b88;
    ReturnValue = local_50;
  }
  RtlUnwindEx(param_2,local_48,param_1,ReturnValue,ContextRecord,HistoryTable);
  pcVar3 = __acrt_iob_func_exref;
  uVar2 = __acrt_iob_func(2);
  pcVar4 = "RtlUnwindEx() failed";
LAB_14000e902:
  FUN_140035c80(uVar2,"libunwind: %s - %s\n","_GCC_specific_handler",pcVar4);
  _File = (FILE *)(*pcVar3)(2);
  fflush(_File);
                    /* WARNING: Subroutine does not return */
  abort();
}

