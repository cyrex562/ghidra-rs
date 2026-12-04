
int FUN_140001d50(longlong *param_1)

{
  longlong local_50;
  longlong local_40;
  longlong local_30;
  int local_c;
  
  if (param_1 == (longlong *)0x0) {
    local_30 = 0;
  }
  else {
    local_30 = FUN_140005f70(param_1,&PTR_PTR_1400580b0,(longlong *)&PTR_PTR_1400581a0,0);
  }
  if (local_30 == 0) {
    if (param_1 == (longlong *)0x0) {
      local_40 = 0;
    }
    else {
      local_40 = FUN_140005f70(param_1,&PTR_PTR_1400580b0,(longlong *)&PTR_PTR_140058088,0);
    }
    if (local_40 == 0) {
      if (param_1 == (longlong *)0x0) {
        local_50 = 0;
      }
      else {
        local_50 = FUN_140005f70(param_1,&PTR_PTR_1400580b0,(longlong *)&PTR_PTR_140058140,0);
      }
      if (local_50 == 0) {
        local_c = 0;
      }
      else {
        local_c = 300;
      }
    }
    else {
      local_c = 200;
    }
  }
  else {
    local_c = FUN_140002870(local_30);
    local_c = local_c + 100;
  }
  return local_c;
}

