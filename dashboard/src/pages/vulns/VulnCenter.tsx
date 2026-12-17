import React from 'react'
import { Alert, Button, Card, Empty, Spin } from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import TaskSelector from '../../components/TaskSelector'
import PageActions from '../../components/PageActions'
import { useTaskSelection } from '../../hooks/useTaskSelection'
import { useScanResults, useFindingsStats } from '../../hooks/scanQueries'
import VulnAnalyticsView from './VulnAnalyticsView'
import VulnListView from './VulnListView'
import VulnCompareView from './VulnCompareView'

/**
 * 漏洞工作台：当前任务的概览、明细与修复对比在同一页面连续呈现，
 * 不再通过页签拆分内容；修复对比使用独立任务选择，互不干扰。
 */
const VulnCenter: React.FC = () => {
  const [taskId, setTaskId] = useTaskSelection()
  const navigate = useNavigate()

  const resultsQuery = useScanResults(taskId, { refetchInterval: 10000 })
  const statsQuery = useFindingsStats(taskId, { refetchInterval: 10000 })
  const vulns = resultsQuery.data?.data || []
  const stats = statsQuery.data
  const loading = resultsQuery.isFetching && !resultsQuery.data
  const error = resultsQuery.error as Error | null
  const hasData = vulns.length > 0
  const typeCount = stats?.type_count ?? new Set(vulns.map((item) => item.type || '未分类')).size
  const totalCount = stats?.total ?? vulns.length

  return (
    <div>
      <PageActions>
        <span className="skx-caption">当前任务</span>
        <TaskSelector value={taskId} onChange={setTaskId} style={{ width: 320 }} />
        <Button
          icon={<ReloadOutlined />}
          onClick={() => resultsQuery.refetch()}
          loading={resultsQuery.isFetching}
        >
          刷新
        </Button>
      </PageActions>

      {error && (
        <Alert
          type="error"
          showIcon
          message="扫描结果加载失败"
          description={`${error.message}。请确认扫描引擎服务（端口 8082）已启动。`}
          style={{ marginBottom: 16 }}
          action={<Button size="small" onClick={() => resultsQuery.refetch()}>重试</Button>}
        />
      )}

      <div className="skx-vuln-sections">
        <section>
          <div className="skx-section-heading">
            <div>
              <div className="skx-section-title">漏洞概览</div>
              <div className="skx-caption">严重度构成、类型分布与受影响 URL</div>
            </div>
            {hasData && (
              <div className="skx-caption skx-num">
                共 {totalCount} 条 · {typeCount} 类
              </div>
            )}
          </div>

          {loading ? (
            <Card>
              <div style={{ textAlign: 'center', padding: 60 }}>
                <Spin size="large" />
              </div>
            </Card>
          ) : hasData ? (
            stats ? (
              <VulnAnalyticsView stats={stats} />
            ) : statsQuery.error ? (
              <Card>
                <Empty description="聚合统计暂不可用，漏洞明细仍可正常查看" />
              </Card>
            ) : (
              <Card>
                <div style={{ textAlign: 'center', padding: 60 }}>
                  <Spin size="large" tip="聚合统计加载中..." />
                </div>
              </Card>
            )
          ) : (
            <Card>
              <Empty description={error ? '扫描结果暂不可用' : '暂无漏洞数据'}>
                {!error && (
                  <Button type="primary" icon={<PlusOutlined />} onClick={() => navigate('/offense/campaigns/new')}>
                    创建扫描任务
                  </Button>
                )}
              </Empty>
            </Card>
          )}
        </section>

        {hasData && (
          <section>
            <div className="skx-section-heading">
              <div>
                <div className="skx-section-title">漏洞明细</div>
                <div className="skx-caption">搜索、筛选并查看完整证据与修复建议</div>
              </div>
            </div>
            <VulnListView vulns={vulns} />
          </section>
        )}

        <section>
          <div className="skx-section-heading">
            <div>
              <div className="skx-section-title">修复对比</div>
              <div className="skx-caption">独立选择基线与复测任务，不影响上方的当前任务</div>
            </div>
          </div>
          <VulnCompareView baseTaskId={taskId} />
        </section>
      </div>
    </div>
  )
}

export default VulnCenter
