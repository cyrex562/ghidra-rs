
bool sqlite3_uri_boolean(undefined8 param_1,undefined8 param_2,int param_3)

{
  bool bVar1;
  char cVar2;
  long lVar3;
  
  lVar3 = sqlite3_uri_parameter();
  bVar1 = param_3 == 0;
  if (lVar3 != 0) {
    cVar2 = getSafetyLevel(lVar3,1,!bVar1);
    bVar1 = cVar2 == '\0';
  }
  return !bVar1;
}

