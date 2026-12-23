
uint FUN_1400186a0(longlong *param_1,undefined1 (*param_2) [16],longlong *param_3,undefined8 param_4
                  )

{
  uint uVar1;
  undefined1 (*pauVar2) [16];
  undefined8 *puVar3;
  undefined1 (*pauVar4) [16];
  int iVar5;
  longlong lVar6;
  
  iVar5 = (int)param_3;
  lVar6 = CONCAT71((int7)((ulonglong)param_4 >> 8),1);
  pauVar4 = param_2;
  pauVar2 = FUN_140018730((longlong)param_1,(byte *)param_2,iVar5,(uint)lVar6,'\0');
  uVar1 = 0;
  if (pauVar2 == (undefined1 (*) [16])0x0) {
    puVar3 = FUN_140005e30(param_2,(double)pauVar4,param_3,lVar6);
    if (puVar3 == (undefined8 *)0x0) {
      uVar1 = 7;
    }
    else {
      uVar1 = FUN_140017f70(param_1,(byte *)param_2,iVar5,1,puVar3,0x140018c20,0,0,0,0,FUN_140002d50
                           );
    }
  }
  return uVar1;
}

