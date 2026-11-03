#include "a750p0_matrix.hpp"
#include <iostream>
#include <stdexcept>
using namespace cng::p0;
void Check(bool value) {if (!value) throw std::runtime_error("matrix/probe regression");}
std::string Output(const PlannedCase& row,bool success,std::uint32_t wsa) {
    const auto& e=kEndpoints[row.endpoint];
    return std::string(row.identity==Identity::Target?"":"CNG_NON_TARGET_PROGRAM=V1\n")+
        e.output+"\n"+(row.identity==Identity::Target?"CNG_LAB_RESULT=":"CNG_NON_TARGET_RESULT=")+
        (success?"SUCCESS":"FAILED")+" WSA_ERROR="+std::to_string(wsa)+"\n"+
        (e.tcp?"TCP_CONNECT_RESULT: ":"UDP_ACK_RESULT: ")+
        (success?(e.tcp?"CONNECTED":"RECEIVED"):"FAILED")+"\n";
}
int main(int argc,char** argv) {
    if (argc==2 && std::string(argv[1])=="--dump-plan") {
        for (const auto& row:kPlan) std::cout<<InvocationId(row)<<"|"<<
            (row.expect_success?"PASS_EXPECTED":"BLOCK_EXPECTED")<<"\n";
        return 0;
    }
    std::size_t cases=0;
    for (const auto& row:kPlan) {
        const auto good=Output(row,row.expect_success,row.expect_success?0u:10013u);
        const auto code=row.expect_success?0u:1u;
        auto decision=EvaluateProbe(row,code,good);
        Check(decision.matched && decision.schema_valid && !decision.attribution_proved);++cases;
        std::string crlf;
        for (char c:good) {if (c=='\n') crlf+='\r';crlf+=c;}
        Check(EvaluateProbe(row,code,crlf).matched);++cases;
        for (const std::string& broken:{good+"\n",good+good,good+"noise",good+"\x01",std::string()}) {
            Check(!EvaluateProbe(row,code,broken).matched);++cases;
        }
        Check(!EvaluateProbe(row,code,good,true).matched);++cases;
        Check(!EvaluateProbe(row,1-code,good).matched);++cases;
        Check(!EvaluateProbe(row,29,good).matched);++cases;
        auto wrong=row;wrong.identity=row.identity==Identity::Target?Identity::NonTarget:Identity::Target;
        Check(!EvaluateProbe(wrong,code,good).matched);++cases;
        wrong=row;wrong.endpoint=(row.endpoint+1)%5;
        Check(!EvaluateProbe(wrong,code,good).matched);++cases;
        for (std::uint32_t error:{10060u,10061u,10047u}) {
            Check(!EvaluateProbe(row,1,Output(row,false,error)).matched);++cases;
        }
        wrong=row;wrong.expect_success=!wrong.expect_success;
        Check(!EvaluateProbe(wrong,code,good).matched);++cases;
    }
    Check(ProbeBudget(100,100)==8000 && ProbeBudget(100,42101)==7999 &&
          ProbeBudget(100,50100)==0 && ProbeBudget(100,99)==0 &&
          ProbeBudget(0,0,60000,0)==0 && ProbeBudget(0,0,60000,60000)==0);++cases;
    std::cout<<"MATRIX_SHARED_CORE_CASES="<<cases<<"\nREAL_TRAFFIC_EXECUTED=False\n";
}
